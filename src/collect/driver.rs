use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::flush::{ServiceRollup, SlotOps, compose_health_reason};
use super::step::{
    AttachDecision, CollectError, admit_ids, classify_cgroup, decide_attach, select_egress,
};
use crate::cgroup::{self, CGROUP_MOUNT, CgroupRollup, CgroupTree, ChildNames};
use crate::config::Config;

const IN_NONBLOCK: i32 = 0x800;
const IN_CLOEXEC: i32 = 0x80000;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_Q_OVERFLOW: u32 = 0x0000_4000;
const IN_IGNORED: u32 = 0x0000_8000;
const WATCH_MASK: u32 = IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVED_FROM | IN_MOVED_TO;

const POLLIN: i16 = 0x1;
const SIGHUP: i32 = 1;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const HANDLED_SIGNALS: [i32; 3] = [SIGTERM, SIGINT, SIGHUP];
const SIGNALFD_SIGINFO_SIZE: usize = 128;
const SIG_BLOCK: i32 = 0;
const SFD_CLOEXEC: i32 = 0x80000;
const SFD_NONBLOCK: i32 = 0x800;
const AT_FDCWD: i32 = -100;
#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MEMBARRIER_CMD_GLOBAL: std::ffi::c_long = 1;
#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const EINVAL_ERRNO: i32 = 22;
#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const ENOSYS_ERRNO: i32 = 38;
#[cfg(all(any(test, feature = "ebpf"), target_arch = "x86_64"))]
const SYS_MEMBARRIER: std::ffi::c_long = 324;
#[cfg(all(any(test, feature = "ebpf"), target_arch = "aarch64"))]
const SYS_MEMBARRIER: std::ffi::c_long = 283;

const RESCAN_MASK: u32 = WATCH_MASK | IN_Q_OVERFLOW;

const _: () = assert!(IN_IGNORED & RESCAN_MASK == 0);

fn inotify_wants_rescan(mask: u32) -> bool {
    mask & RESCAN_MASK != 0
}

fn cgroup_watch_paths(rollup: Option<&CgroupRollup>) -> BTreeMap<PathBuf, Option<u64>> {
    let mut paths = BTreeMap::new();
    // `system.slice` has no unit generation. `None` stays stable across rescans.
    paths.insert(Path::new(CGROUP_MOUNT).join("system.slice"), None);
    if let Some(rollup) = rollup {
        for unit in &rollup.units {
            if let Some(rel) = &unit.rel_path {
                let Ok(normalized) = cgroup::normalize_cgroup_path(rel) else {
                    continue;
                };
                if normalized.class == cgroup::CgroupPathClass::UserSlice {
                    continue;
                }
                paths.insert(
                    Path::new(CGROUP_MOUNT).join(&normalized.rel),
                    unit.generation_id,
                );
            }
        }
    }
    paths
}

/// Paths to drop and paths to add.
///
/// A path whose `generation_id` changed is in both lists: the old watch is on the
/// deleted inode, and the recreated directory needs a new watch. `IN_Q_OVERFLOW` can
/// drop the `IN_IGNORED` that would have cleared the stale descriptor. An unchanged
/// path and generation produces an empty diff.
fn watch_diff(
    current: &BTreeMap<PathBuf, Option<u64>>,
    desired: &BTreeMap<PathBuf, Option<u64>>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut remove = Vec::new();
    let mut add = Vec::new();
    for (path, generation) in current {
        match desired.get(path) {
            Some(next) if next == generation => {}
            Some(_) => {
                remove.push(path.clone());
                add.push(path.clone());
            }
            None => remove.push(path.clone()),
        }
    }
    for path in desired.keys() {
        if !current.contains_key(path) {
            add.push(path.clone());
        }
    }
    remove.sort();
    add.sort();
    (remove, add)
}

pub(super) fn sync_watches(watch: &mut CgroupWatch, rollup: &ServiceRollup) {
    let paths = match rollup {
        ServiceRollup::Ready(rollup) => cgroup_watch_paths(Some(rollup)),
        ServiceRollup::Off | ServiceRollup::Failed(_) => cgroup_watch_paths(None),
    };
    watch.sync(&paths);
}

pub(super) enum Opened {
    Ready { link: Link, reason: String },
    Degraded(String),
}

pub(super) fn open_enabled(config: &Config, rollup: &ServiceRollup) -> Opened {
    match rollup {
        ServiceRollup::Ready(rollup) => open_attached(config, Ok(rollup)),
        ServiceRollup::Failed(err) => open_attached(config, Err(err)),
        ServiceRollup::Off => Opened::Degraded("services disabled".to_string()),
    }
}

fn open_attached(config: &Config, rollup: Result<&CgroupRollup, &CollectError>) -> Opened {
    let release = read_text("/proc/sys/kernel/osrelease").unwrap_or_default();
    let self_cgroup = read_text("/proc/self/cgroup").unwrap_or_default();
    let controllers = Path::new(CGROUP_MOUNT).join("cgroup.controllers").is_file();
    let layout = classify_cgroup(&self_cgroup, controllers);
    let primary = config.primary_interface().name.as_str();
    let ifindex = read_ifindex(primary);
    match decide_attach(
        cfg!(feature = "ebpf"),
        release.trim(),
        layout,
        primary,
        ifindex,
    ) {
        AttachDecision::Degrade { reason } => Opened::Degraded(reason),
        AttachDecision::Attach { ifindex } => {
            let rollup = match rollup {
                Ok(rollup) => rollup,
                Err(err) => return Opened::Degraded(format!("cgroup scan failed: {err}")),
            };
            match load_attached(ifindex, release.trim(), rollup) {
                Ok((link, reason)) => Opened::Ready { link, reason },
                Err(err) => Opened::Degraded(format!("attach failed on '{primary}': {err}")),
            }
        }
    }
}

fn read_text(path: &str) -> io::Result<String> {
    fs::read_to_string(path)
}

pub(super) fn read_ifindex(name: &str) -> u32 {
    let path = Path::new("/sys/class/net").join(name).join("ifindex");
    fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

pub(crate) struct FsCgroupTree;

impl CgroupTree for FsCgroupTree {
    fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
        let path = if rel_path.is_empty() {
            PathBuf::from(CGROUP_MOUNT)
        } else {
            Path::new(CGROUP_MOUNT).join(rel_path)
        };
        read_kernfs_id(&path)
    }

    fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames {
        let path = if rel_path.is_empty() {
            PathBuf::from(CGROUP_MOUNT)
        } else {
            Path::new(CGROUP_MOUNT).join(rel_path)
        };
        read_child_names(&path, limit)
    }
}

fn read_child_names(path: &Path, limit: usize) -> ChildNames {
    let mut names = Vec::new();
    let Ok(entries) = fs::read_dir(path) else {
        return ChildNames::default();
    };
    let mut truncated = false;
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name == "." || name == ".." || name.contains('/') {
            continue;
        }
        if names.len() >= limit {
            truncated = true;
            break;
        }
        names.push(name.to_string());
    }
    names.sort();
    ChildNames { names, truncated }
}

#[repr(C)]
struct FileHandle {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; 8],
}

const _: () = assert!(std::mem::size_of::<FileHandle>() == 16);
const _: () = assert!(std::mem::align_of::<FileHandle>() >= 4);

fn read_kernfs_id(path: &Path) -> Option<u64> {
    let text = path.to_str()?;
    let c_path = std::ffi::CString::new(text).ok()?;
    let mut handle = FileHandle {
        handle_bytes: cgroup::CGROUP_HANDLE_BYTES,
        handle_type: 0,
        f_handle: [0u8; 8],
    };
    let mut mount_id = 0i32;
    // SAFETY: `c_path` is NUL-terminated and `handle` matches `struct file_handle` with
    // 4-byte alignment and 8-byte `f_handle` capacity.
    let rc = unsafe { name_to_handle_at(AT_FDCWD, c_path.as_ptr(), &mut handle, &mut mount_id, 0) };
    if rc != 0 {
        return None;
    }
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&handle.handle_bytes.to_ne_bytes());
    raw[4..8].copy_from_slice(&handle.handle_type.to_ne_bytes());
    raw[8..16].copy_from_slice(&handle.f_handle);
    cgroup::parse_cgroup_id_handle(&raw).ok()
}

pub(super) enum Link {
    #[cfg(feature = "ebpf")]
    Live(crate::bpf_attach::AttachHandle),
    Idle,
}

impl Link {
    pub(super) fn empty() -> Self {
        Self::Idle
    }

    pub(super) fn bound_ifindex(&self) -> Option<u32> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => Some(handle.ifindex()),
            Self::Idle => None,
        }
    }

    pub(super) fn set_slot_count(&mut self, slot_count: usize) {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.set_slot_count(slot_count),
            Self::Idle => {
                let _ = slot_count;
            }
        }
    }

    pub(super) fn shutdown(&mut self) {
        *self = Self::Idle;
    }
}

impl SlotOps for Link {
    fn is_live(&self) -> bool {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(_) => true,
            Self::Idle => false,
        }
    }

    fn sums(&self) -> Result<Option<[netledger_bpf_abi::SlotCounters; 32]>, String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.sums().map(Some),
            Self::Idle => Ok(None),
        }
    }

    fn remove_stale_ids(
        &mut self,
        active_ids: &[(u64, u32)],
        reset_slots: &[u32],
        preserve_slots: &[u32],
    ) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.remove_stale_ids(active_ids, reset_slots, preserve_slots),
            Self::Idle => {
                let _ = (active_ids, reset_slots, preserve_slots);
                Ok(())
            }
        }
    }

    fn wait_rcu_grace_period(&mut self) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(_) => wait_linux_rcu_grace_period(),
            Self::Idle => Ok(()),
        }
    }

    fn zero_slot(&mut self, slot: u32) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.zero_slot(slot),
            Self::Idle => {
                let _ = slot;
                Ok(())
            }
        }
    }

    fn insert_ids(&mut self, active_ids: &[(u64, u32)]) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.insert_ids(active_ids),
            Self::Idle => {
                let _ = active_ids;
                Ok(())
            }
        }
    }
}

#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn wait_linux_rcu_grace_period() -> Result<(), String> {
    // SAFETY: variadic `syscall` with `SYS_MEMBARRIER`, `MEMBARRIER_CMD_GLOBAL` (1), and
    // flags `0` takes no pointers and runs Linux `synchronize_rcu()` across all CPUs so any
    // in-flight eBPF program that read an evicted cgroup slot completes before `zero_slot()`.
    let rc = unsafe { syscall(SYS_MEMBARRIER, MEMBARRIER_CMD_GLOBAL, 0 as std::ffi::c_long) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(ENOSYS_ERRNO | EINVAL_ERRNO)) {
        return Ok(());
    }
    Err(format!("membarrier(MEMBARRIER_CMD_GLOBAL) failed: {err}"))
}

#[cfg(all(
    any(test, feature = "ebpf"),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn wait_linux_rcu_grace_period() -> Result<(), String> {
    Ok(())
}

fn load_attached(
    ifindex: u32,
    release: &str,
    rollup: &CgroupRollup,
) -> Result<(Link, String), String> {
    let admitted = admit_ids(rollup, netledger_bpf_abi::CGROUP_MAP_CAP as usize);
    let reason = compose_health_reason(
        None,
        &rollup.search_limited,
        &rollup.truncated,
        &admitted.overflow,
    );
    let hook = select_egress(false, release);
    #[cfg(feature = "ebpf")]
    {
        let handle = crate::bpf_attach::attach(ifindex, rollup.units.len(), &admitted.ids, hook)?;
        Ok((Link::Live(handle), reason))
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = (ifindex, admitted.ids, reason, hook);
        Err(super::step::EBPF_UNAVAILABLE_REASON.to_string())
    }
}

#[repr(C)]
struct SigSet([std::ffi::c_ulong; 16]);

const _: () = assert!(std::mem::size_of::<SigSet>() == 128);
const _: () = assert!(std::mem::align_of::<SigSet>() >= std::mem::align_of::<std::ffi::c_ulong>());

fn build_signal_sigset() -> Result<SigSet, CollectError> {
    let mut mask = SigSet([0; 16]);
    // SAFETY: `mask` is properly aligned and sized for Linux `sigset_t`.
    let rc = unsafe { sigemptyset(&mut mask) };
    if rc != 0 {
        return Err(CollectError::new(format!(
            "sigemptyset failed: {}",
            io::Error::last_os_error()
        )));
    }
    for sig in HANDLED_SIGNALS {
        // SAFETY: `mask` was initialized by `sigemptyset` above.
        let rc = unsafe { sigaddset(&mut mask, sig) };
        if rc != 0 {
            return Err(CollectError::new(format!(
                "sigaddset({sig}) failed: {}",
                io::Error::last_os_error()
            )));
        }
    }
    Ok(mask)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SignalKind {
    Shutdown,
    Reload,
}

fn merge_signal_kind(current: Option<SignalKind>, next: Option<SignalKind>) -> Option<SignalKind> {
    match (current, next) {
        (Some(SignalKind::Shutdown), _) | (_, Some(SignalKind::Shutdown)) => {
            Some(SignalKind::Shutdown)
        }
        (Some(SignalKind::Reload), _) | (_, Some(SignalKind::Reload)) => Some(SignalKind::Reload),
        (None, None) => None,
    }
}

/// Parses one or more `struct signalfd_siginfo` records (128 bytes each, `ssi_signo` at offset 0).
/// Shutdown signals (`SIGTERM`, `SIGINT`) take precedence over `SIGHUP` when both arrive together.
fn parse_signalfd_signals(buf: &[u8]) -> Option<SignalKind> {
    let mut kind = None;
    let mut offset = 0usize;
    while offset + SIGNALFD_SIGINFO_SIZE <= buf.len() {
        let Some(signo_bytes) = read_ne4(buf, offset) else {
            break;
        };
        let signo = i32::try_from(u32::from_ne_bytes(signo_bytes)).ok();
        let next = match signo {
            Some(SIGTERM | SIGINT) => Some(SignalKind::Shutdown),
            Some(SIGHUP) => Some(SignalKind::Reload),
            _ => None,
        };
        kind = merge_signal_kind(kind, next);
        offset += SIGNALFD_SIGINFO_SIZE;
    }
    kind
}

pub(super) struct SignalFd {
    fd: i32,
}

impl SignalFd {
    pub(super) fn install() -> Result<Self, CollectError> {
        let mask = build_signal_sigset()?;
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let rc = unsafe { sigprocmask(SIG_BLOCK, &mask, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(CollectError::new(format!(
                "sigprocmask failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let fd = unsafe { signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK) };
        if fd < 0 {
            return Err(CollectError::new(format!(
                "signalfd failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self { fd })
    }

    fn drain_signals(&self) -> Option<SignalKind> {
        let mut kind = None;
        let mut buf = [0u8; SIGNALFD_SIGINFO_SIZE * 8];
        loop {
            let n = unsafe { c_read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let Ok(len) = usize::try_from(n) else {
                break;
            };
            kind = merge_signal_kind(kind, parse_signalfd_signals(&buf[..len]));
        }
        kind
    }

    pub(super) fn wait(
        &self,
        watches: Option<&mut CgroupWatch>,
        timeout_ms: i32,
    ) -> Result<WaitEvent, CollectError> {
        let watch_fd = watches.as_ref().map(|watch| watch.fd).unwrap_or(-1);
        // A rescan or overflow saved while replacing watches must not wait out the
        // full timeout. `poll` still runs so signals are observed without blocking.
        let timeout_ms = if watches.as_ref().is_some_and(|watch| watch.has_pending()) {
            0
        } else {
            timeout_ms
        };
        let mut polls = [
            PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: watch_fd,
                events: POLLIN,
                revents: 0,
            },
        ];
        let count = if watches.is_some() { 2 } else { 1 };
        loop {
            let rc = unsafe { poll(polls.as_mut_ptr(), count, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(CollectError::new(format!("poll failed: {err}")));
            }
            break;
        }
        let mut event = WaitEvent {
            signal: if polls[0].revents & POLLIN != 0 {
                self.drain_signals()
            } else {
                None
            },
            inotify: false,
            overflow: false,
        };
        if let Some(watch) = watches {
            if polls[1].revents & POLLIN != 0 {
                let (inotify, overflow) = watch.drain();
                event.inotify = inotify;
                event.overflow = overflow;
            }
            let (pending_rescan, pending_overflow) = watch.take_pending();
            event.inotify |= pending_rescan;
            event.overflow |= pending_overflow;
        }
        Ok(event)
    }
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        unsafe { c_close(self.fd) };
    }
}

pub(super) struct WaitEvent {
    pub(super) signal: Option<SignalKind>,
    pub(super) inotify: bool,
    pub(super) overflow: bool,
}

pub(super) struct CgroupWatch {
    fd: i32,
    /// Watch descriptor and the unit `generation_id` it was installed for.
    /// `system.slice` uses `None`.
    by_path: BTreeMap<PathBuf, (i32, Option<u64>)>,
    /// Rescan or overflow seen while draining `IN_IGNORED` during [`Self::sync`].
    pending_rescan: bool,
    pending_overflow: bool,
}

fn read_ne4(buf: &[u8], offset: usize) -> Option<[u8; 4]> {
    let end = offset.checked_add(4)?;
    buf.get(offset..end)?.try_into().ok()
}

impl CgroupWatch {
    pub(super) fn open() -> io::Result<Self> {
        let fd = unsafe { inotify_init1(IN_CLOEXEC | IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            by_path: BTreeMap::new(),
            pending_rescan: false,
            pending_overflow: false,
        })
    }

    fn has_pending(&self) -> bool {
        self.pending_rescan || self.pending_overflow
    }

    fn take_pending(&mut self) -> (bool, bool) {
        let pending = (self.pending_rescan, self.pending_overflow);
        self.pending_rescan = false;
        self.pending_overflow = false;
        pending
    }

    pub(super) fn drain_events(&mut self) -> (bool, bool) {
        let (saw, overflow) = self.drain();
        let (pending_rescan, pending_overflow) = self.take_pending();
        (saw | pending_rescan, overflow | pending_overflow)
    }

    /// Add watches that are missing and drop watches whose path or generation left the set.
    ///
    /// An unchanged path and generation keeps its watch descriptor. A new `generation_id`
    /// replaces the watch, including when `IN_Q_OVERFLOW` dropped `IN_IGNORED` for the
    /// deleted inode. Removing a watch queues `IN_IGNORED`. Those events are drained before
    /// new watches are added, so a reused descriptor is not mistaken for the watch that just
    /// went away. A real create, delete, or overflow read by that drain is kept and reported
    /// on the next wait. `IN_IGNORED` alone does not.
    fn sync(&mut self, desired: &BTreeMap<PathBuf, Option<u64>>) {
        let current: BTreeMap<PathBuf, Option<u64>> = self
            .by_path
            .iter()
            .map(|(path, (_, generation))| (path.clone(), *generation))
            .collect();
        let (remove, add) = watch_diff(&current, desired);
        if remove.is_empty() && add.is_empty() {
            return;
        }
        for path in &remove {
            if let Some((wd, _)) = self.by_path.remove(path) {
                unsafe { inotify_rm_watch(self.fd, wd) };
            }
        }
        if !remove.is_empty() {
            let (saw, overflow) = self.drain();
            self.pending_rescan |= saw;
            self.pending_overflow |= overflow;
        }
        for path in add {
            let generation = desired.get(&path).copied().unwrap_or(None);
            self.add(path, generation);
        }
    }

    fn add(&mut self, path: PathBuf, generation: Option<u64>) {
        let Some(text) = path.to_str() else {
            return;
        };
        let Ok(c_path) = std::ffi::CString::new(text) else {
            return;
        };
        let wd = unsafe { inotify_add_watch(self.fd, c_path.as_ptr(), WATCH_MASK) };
        if wd >= 0 {
            self.by_path.insert(path, (wd, generation));
        }
    }

    fn drain(&mut self) -> (bool, bool) {
        let mut saw = false;
        let mut overflow = false;
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { c_read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let Ok(len) = usize::try_from(n) else {
                break;
            };
            let mut offset = 0usize;
            while offset + 16 <= len {
                let Some(wd_bytes) = read_ne4(&buf, offset) else {
                    break;
                };
                let Some(mask_bytes) = read_ne4(&buf, offset + 4) else {
                    break;
                };
                let wd = i32::from_ne_bytes(wd_bytes);
                let mask = u32::from_ne_bytes(mask_bytes);
                if mask & IN_IGNORED != 0 {
                    self.by_path.retain(|_, (known, _)| *known != wd);
                }
                if inotify_wants_rescan(mask) {
                    saw = true;
                }
                if mask & IN_Q_OVERFLOW != 0 {
                    overflow = true;
                }
                let Some(name_bytes) = read_ne4(&buf, offset + 12) else {
                    break;
                };
                let Some(name_len) = usize::try_from(u32::from_ne_bytes(name_bytes)).ok() else {
                    break;
                };
                let step = 16 + name_len;
                if offset + step > len {
                    break;
                }
                offset += step;
            }
        }
        (saw, overflow)
    }
}

impl Drop for CgroupWatch {
    fn drop(&mut self) {
        unsafe { c_close(self.fd) };
    }
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn name_to_handle_at(
        dirfd: i32,
        pathname: *const std::ffi::c_char,
        handle: *mut FileHandle,
        mount_id: *mut i32,
        flags: i32,
    ) -> i32;
    fn sigemptyset(set: *mut SigSet) -> i32;
    fn sigaddset(set: *mut SigSet, signum: i32) -> i32;
    #[cfg(test)]
    fn sigismember(set: *const SigSet, signum: i32) -> i32;
    fn sigprocmask(how: i32, set: *const SigSet, oldset: *mut SigSet) -> i32;
    fn signalfd(fd: i32, mask: *const SigSet, flags: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, pathname: *const std::ffi::c_char, mask: u32) -> i32;
    fn inotify_rm_watch(fd: i32, wd: i32) -> i32;
    #[link_name = "read"]
    fn c_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    #[link_name = "close"]
    fn c_close(fd: i32) -> i32;
    #[cfg(all(
        any(test, feature = "ebpf"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
}

#[cfg(test)]
mod tests {
    use super::super::flush::{
        FlushEnv, HealthState, RollupInput, ServiceRollup, SlotOps, flush_with,
        snapshot_from_rollup,
    };
    use super::super::step::{BpfHealth, CollectError, CollectHealth, CollectWake};
    use super::*;
    use crate::cgroup::rollup_units;
    use crate::clock::{Clock, ClockSnapshot};
    use crate::ledger::LedgerStore;
    use crate::source::{CounterSource, EntityKey, RawCounterSample};
    use netledger_bpf_abi::SlotCounters;
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn ignored_inotify_events_do_not_request_a_rescan() {
        assert!(!inotify_wants_rescan(IN_IGNORED));
        assert!(inotify_wants_rescan(IN_DELETE));
        assert!(inotify_wants_rescan(IN_Q_OVERFLOW));
    }

    #[test]
    fn unchanged_inotify_sync_keeps_the_watch_and_does_not_queue_a_rescan() {
        let dir = temp_dir("inotify");
        fs::create_dir_all(&dir).unwrap();
        let mut watch = CgroupWatch::open().expect("inotify");
        let paths = BTreeMap::from([(dir.clone(), None)]);
        watch.sync(&paths);
        let (wd, generation) = watch.by_path.get(&dir).copied().expect("watch added");
        assert_eq!(generation, None);
        watch.sync(&paths);
        assert_eq!(watch.by_path.get(&dir).copied(), Some((wd, None)));
        assert_eq!(watch.by_path.len(), 1);
        let (saw, overflow) = watch.drain();
        assert!(!saw);
        assert!(!overflow);

        let child = dir.join("unit.service");
        fs::create_dir(&child).unwrap();
        let (saw, overflow) = watch.drain();
        assert!(saw);
        assert!(!overflow);
        assert_eq!(watch.by_path.get(&dir).copied(), Some((wd, None)));

        let next = BTreeMap::from([(child.clone(), None)]);
        watch.sync(&next);
        assert!(!watch.by_path.contains_key(&dir));
        assert!(watch.by_path.contains_key(&child));
        let (saw, overflow) = watch.drain();
        assert!(!saw, "IN_IGNORED from a removed watch is not a rescan");
        assert!(!overflow);
        assert!(watch.by_path.contains_key(&child));
        assert!(
            !watch.has_pending(),
            "IN_IGNORED alone does not request another rescan"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_preserves_a_create_seen_while_removing_another_watch() {
        let dir = temp_dir("inotify-pending");
        let keep = dir.join("keep");
        let drop_dir = dir.join("drop");
        fs::create_dir_all(&keep).unwrap();
        fs::create_dir_all(&drop_dir).unwrap();
        let mut watch = CgroupWatch::open().expect("inotify");
        let both = BTreeMap::from([(keep.clone(), None), (drop_dir.clone(), None)]);
        watch.sync(&both);
        assert!(!watch.has_pending());

        let only_keep = BTreeMap::from([(keep.clone(), None)]);
        watch.sync(&only_keep);
        assert!(
            !watch.has_pending(),
            "removing a watch with no other events leaves no pending rescan"
        );
        assert_eq!(watch.take_pending(), (false, false));
        assert!(!watch.by_path.contains_key(&drop_dir));

        watch.sync(&both);
        assert!(!watch.has_pending());
        fs::create_dir(keep.join("child")).unwrap();
        watch.sync(&only_keep);
        assert!(watch.has_pending());
        assert_eq!(watch.take_pending(), (true, false));
        assert!(!watch.has_pending());
        assert!(watch.by_path.contains_key(&keep));
        assert!(!watch.by_path.contains_key(&drop_dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recreated_unit_directory_replaces_the_watch_when_generation_changes() {
        let dir = temp_dir("inotify-gen");
        let unit = dir.join("edge-proxy.service");
        fs::create_dir_all(&unit).unwrap();
        let mut watch = CgroupWatch::open().expect("inotify");
        let mut desired = BTreeMap::from([(unit.clone(), Some(10u64))]);
        watch.sync(&desired);
        let (old_wd, generation) = watch.by_path.get(&unit).copied().expect("watched");
        assert_eq!(generation, Some(10));

        let current: BTreeMap<PathBuf, Option<u64>> = watch
            .by_path
            .iter()
            .map(|(path, (_, generation))| (path.clone(), *generation))
            .collect();
        let (remove, add) = watch_diff(&current, &desired);
        assert!(remove.is_empty());
        assert!(add.is_empty());
        watch.sync(&desired);
        assert_eq!(watch.by_path.get(&unit).copied(), Some((old_wd, Some(10))));

        // Recreate the directory at the same path and leave IN_IGNORED queued, as
        // IN_Q_OVERFLOW would if it dropped that event before drain saw it.
        fs::remove_dir(&unit).unwrap();
        fs::create_dir(&unit).unwrap();
        assert_eq!(watch.by_path.get(&unit).copied(), Some((old_wd, Some(10))));

        desired.insert(unit.clone(), Some(11));
        let (remove, add) = watch_diff(&current, &desired);
        assert_eq!(remove, vec![unit.clone()]);
        assert_eq!(add, vec![unit.clone()]);
        watch.sync(&desired);

        let (new_wd, generation) = watch.by_path.get(&unit).copied().expect("rewatched");
        assert_eq!(generation, Some(11));
        assert_ne!(new_wd, old_wd);
        watch.sync(&desired);
        assert_eq!(watch.by_path.get(&unit).copied(), Some((new_wd, Some(11))));

        let child = unit.join("child");
        fs::create_dir(&child).unwrap();
        let (saw, overflow) = watch.drain();
        assert!(saw, "the recreated directory is watched");
        assert!(!overflow);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signal_sigset_includes_sigterm_sigint_and_sighup() {
        let mask = build_signal_sigset().unwrap();
        // SAFETY: `mask` was initialized by `build_signal_sigset`.
        unsafe {
            assert_eq!(sigismember(&mask, SIGTERM), 1);
            assert_eq!(sigismember(&mask, SIGINT), 1);
            assert_eq!(sigismember(&mask, SIGHUP), 1);
        }
    }

    fn encode_siginfo(signos: &[i32]) -> Vec<u8> {
        let mut buf = vec![0u8; signos.len() * SIGNALFD_SIGINFO_SIZE];
        for (idx, &sig) in signos.iter().enumerate() {
            let sig_u32 = u32::try_from(sig).unwrap();
            let start = idx * SIGNALFD_SIGINFO_SIZE;
            buf[start..start + 4].copy_from_slice(&sig_u32.to_ne_bytes());
        }
        buf
    }

    #[test]
    fn parse_signalfd_signals_distinguishes_reload_and_shutdown() {
        assert_eq!(parse_signalfd_signals(&[]), None);
        assert_eq!(
            parse_signalfd_signals(&[0u8; SIGNALFD_SIGINFO_SIZE - 1]),
            None
        );
        assert_eq!(
            parse_signalfd_signals(&encode_siginfo(&[SIGHUP])),
            Some(SignalKind::Reload)
        );
        assert_eq!(
            parse_signalfd_signals(&encode_siginfo(&[SIGTERM])),
            Some(SignalKind::Shutdown)
        );
        assert_eq!(
            parse_signalfd_signals(&encode_siginfo(&[SIGINT])),
            Some(SignalKind::Shutdown)
        );
        assert_eq!(
            parse_signalfd_signals(&encode_siginfo(&[SIGHUP, SIGHUP])),
            Some(SignalKind::Reload)
        );
    }

    #[test]
    fn parse_signalfd_signals_prioritizes_shutdown_over_concurrent_sighup() {
        assert_eq!(
            parse_signalfd_signals(&encode_siginfo(&[SIGHUP, SIGTERM])),
            Some(SignalKind::Shutdown)
        );
        assert_eq!(
            parse_signalfd_signals(&encode_siginfo(&[SIGTERM, SIGHUP])),
            Some(SignalKind::Shutdown)
        );
        assert_eq!(
            parse_signalfd_signals(&encode_siginfo(&[SIGHUP, SIGINT])),
            Some(SignalKind::Shutdown)
        );
        assert_eq!(
            merge_signal_kind(Some(SignalKind::Reload), Some(SignalKind::Shutdown)),
            Some(SignalKind::Shutdown)
        );
        assert_eq!(
            merge_signal_kind(Some(SignalKind::Shutdown), Some(SignalKind::Reload)),
            Some(SignalKind::Shutdown)
        );
    }

    #[test]
    fn linux_rcu_grace_period_barrier_succeeds() {
        wait_linux_rcu_grace_period().unwrap();
    }

    struct CountingTree<'a> {
        inner: &'a crate::cgroup::MemoryCgroupTree,
        calls: &'a std::cell::Cell<usize>,
    }

    impl CgroupTree for CountingTree<'_> {
        fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
            self.calls.set(self.calls.get() + 1);
            self.inner.cgroup_id(rel_path)
        }

        fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames {
            self.calls.set(self.calls.get() + 1);
            self.inner.child_names(rel_path, limit)
        }
    }

    fn units_rollup(config: &Config, tree: &dyn CgroupTree) -> CgroupRollup {
        let units: Vec<&str> = config.services.units.iter().map(String::as_str).collect();
        rollup_units(tree, &units).unwrap()
    }

    struct LiveTotals {
        totals: [SlotCounters; 32],
    }

    impl LiveTotals {
        fn new() -> Self {
            Self {
                totals: [SlotCounters::default(); 32],
            }
        }
    }

    impl SlotOps for LiveTotals {
        fn is_live(&self) -> bool {
            true
        }

        fn sums(&self) -> Result<Option<[SlotCounters; 32]>, String> {
            Ok(Some(self.totals))
        }

        fn remove_stale_ids(
            &mut self,
            _active_ids: &[(u64, u32)],
            _reset_slots: &[u32],
            _preserve_slots: &[u32],
        ) -> Result<(), String> {
            Ok(())
        }

        fn wait_rcu_grace_period(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn zero_slot(&mut self, slot: u32) -> Result<(), String> {
            self.totals[usize::try_from(slot).unwrap()] = SlotCounters::default();
            Ok(())
        }

        fn insert_ids(&mut self, _active_ids: &[(u64, u32)]) -> Result<(), String> {
            Ok(())
        }
    }

    struct SliceSource(Vec<RawCounterSample>);

    impl CounterSource for SliceSource {
        fn read_counters(&self) -> Result<Vec<RawCounterSample>, crate::source::SourceError> {
            Ok(self.0.clone())
        }
    }

    struct TestClock {
        snap: RefCell<ClockSnapshot>,
    }

    impl TestClock {
        fn new(wall: &str, boot_secs: u64) -> Self {
            Self {
                snap: RefCell::new(ClockSnapshot {
                    wall_time: wall.parse().unwrap(),
                    boot_time_ns: boot_secs * 1_000_000_000,
                    boot_id: "boot".to_string(),
                }),
            }
        }

        fn set(&self, wall: &str, boot_secs: u64) {
            *self.snap.borrow_mut() = ClockSnapshot {
                wall_time: wall.parse().unwrap(),
                boot_time_ns: boot_secs * 1_000_000_000,
                boot_id: "boot".to_string(),
            };
        }
    }

    impl Clock for TestClock {
        fn now(&self) -> Result<ClockSnapshot, crate::clock::ClockError> {
            Ok(self.snap.borrow().clone())
        }
    }

    fn nic(name: &str, rx: u64, tx: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            generation_id: 2,
        }
    }

    fn enabled_config(dir: &Path) -> Config {
        Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = true
            units = ["edge-proxy.service", "app.service"]
            "#,
            dir.display()
        ))
        .unwrap()
    }

    #[test]
    fn one_rollup_updates_watches_and_the_snapshot_without_a_second_walk() {
        let dir = temp_dir("rollup-once");
        let cfg = enabled_config(&dir);
        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();
        let calls = std::cell::Cell::new(0usize);
        let counting = CountingTree {
            inner: &tree,
            calls: &calls,
        };
        let rollup = units_rollup(&cfg, &counting);
        let walked = calls.get();
        assert!(walked > 0);

        let paths = cgroup_watch_paths(Some(&rollup));
        let slice = PathBuf::from("/sys/fs/cgroup/system.slice");
        let unit = PathBuf::from("/sys/fs/cgroup/system.slice/edge-proxy.service");
        assert_eq!(paths.get(&slice).copied(), Some(None));
        assert_eq!(paths.get(&unit).copied(), Some(Some(10)));
        assert!(!paths.keys().any(|path| path.ends_with("app.service")));
        let (remove, add) = watch_diff(&paths, &paths);
        assert!(remove.is_empty());
        assert!(add.is_empty());

        let mut narrowed = paths.clone();
        narrowed.remove(&unit);
        let (remove, add) = watch_diff(&paths, &narrowed);
        assert_eq!(remove, vec![unit]);
        assert!(add.is_empty());

        let mut ops = LiveTotals::new();
        ops.totals[0] = SlotCounters { rx: 4, tx: 1 };
        let snapshot = snapshot_from_rollup(&rollup, &[], &BTreeSet::new());
        assert_eq!(snapshot.observed.len(), 1);
        assert_eq!(snapshot.observed[0].state.unit, "edge-proxy.service");
        assert_eq!(snapshot.observed[0].state.generation_id, 10);
        assert_eq!(snapshot.observed[0].state.rx_bytes, 0);
        assert_eq!(
            calls.get(),
            walked,
            "snapshot and watch paths reuse the rollup"
        );

        let off = ServiceRollup::Off;
        let failed = ServiceRollup::Failed(CollectError::new("cgroup walk failed"));
        let ready = ServiceRollup::Ready(rollup);
        fs::create_dir_all(&dir).unwrap();
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 0)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        flush_with(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&off),
        )
        .unwrap();
        clock.set("2026-12-04T00:01:00Z", 1_060);
        flush_with(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&failed),
        )
        .unwrap();
        assert_eq!(
            calls.get(),
            walked,
            "off and failed rollups do not walk again"
        );
        assert!(tracked.is_empty());
        clock.set("2026-12-04T00:02:00Z", 1_120);
        flush_with(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ready),
        )
        .unwrap();
        assert_eq!(calls.get(), walked, "a prepared rollup is not walked again");
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].state.unit, "edge-proxy.service");
        assert_eq!(tracked[0].state.rx_bytes, 4);
        assert_eq!(tracked[0].state.tx_bytes, 1);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            cgroup_watch_paths(None),
            BTreeMap::from([(PathBuf::from("/sys/fs/cgroup/system.slice"), None)])
        );
    }

    #[test]
    fn socket_unit_watch_paths_follow_generation_beside_a_service() {
        let dir = temp_dir("socket-paths");
        let cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["ssh.socket", "haproxy.service"]
            "#,
            dir.display()
        ))
        .unwrap();
        let mut live = crate::cgroup::MemoryCgroupTree::default();
        live.insert("system.slice/ssh.socket", 20).unwrap();
        live.insert("system.slice/ssh.socket/child", 21).unwrap();
        live.insert("system.slice/haproxy.service", 30).unwrap();
        let rollup = units_rollup(&cfg, &live);
        assert_eq!(rollup.units[0].cgroup_ids, vec![20, 21]);
        let paths = cgroup_watch_paths(Some(&rollup));
        let socket = PathBuf::from("/sys/fs/cgroup/system.slice/ssh.socket");
        let service = PathBuf::from("/sys/fs/cgroup/system.slice/haproxy.service");
        assert_eq!(paths.get(&socket).copied(), Some(Some(20)));
        assert_eq!(paths.get(&service).copied(), Some(Some(30)));
        assert!(!paths.keys().any(|path| path.ends_with("child")));

        let mut recreated = crate::cgroup::MemoryCgroupTree::default();
        recreated.insert("system.slice/ssh.socket", 22).unwrap();
        recreated
            .insert("system.slice/haproxy.service", 30)
            .unwrap();
        let next_paths = cgroup_watch_paths(Some(&units_rollup(&cfg, &recreated)));
        let (remove, add) = watch_diff(&paths, &next_paths);
        assert_eq!(remove, vec![socket.clone()]);
        assert_eq!(add, vec![socket.clone()]);
        assert_eq!(next_paths.get(&service).copied(), Some(Some(30)));

        let mut gone = crate::cgroup::MemoryCgroupTree::default();
        gone.insert("system.slice/haproxy.service", 30).unwrap();
        let gone_rollup = units_rollup(&cfg, &gone);
        assert_eq!(gone_rollup.units[0].generation_id, None);
        assert_eq!(gone_rollup.units[1].generation_id, Some(30));
        let gone_paths = cgroup_watch_paths(Some(&gone_rollup));
        let (remove, add) = watch_diff(&next_paths, &gone_paths);
        assert!(!gone_paths.contains_key(&socket));
        assert_eq!(remove, vec![socket]);
        assert!(add.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cgroup_watch_paths_excludes_user_slice_entries() {
        let rollup = CgroupRollup {
            units: vec![
                cgroup::UnitRollup {
                    unit: "spoof.service".to_string(),
                    slot: 0,
                    rel_path: Some(
                        "user.slice/user-1000.slice/user@1000.service/app.slice/spoof.service"
                            .to_string(),
                    ),
                    depth: 5,
                    generation_id: Some(4242),
                    cgroup_ids: vec![4242],
                },
                cgroup::UnitRollup {
                    unit: "root-user.service".to_string(),
                    slot: 1,
                    rel_path: Some("user.slice".to_string()),
                    depth: 1,
                    generation_id: Some(4243),
                    cgroup_ids: vec![4243],
                },
                cgroup::UnitRollup {
                    unit: "custom.service".to_string(),
                    slot: 2,
                    rel_path: Some("custom.slice/custom.service".to_string()),
                    depth: 2,
                    generation_id: Some(9001),
                    cgroup_ids: vec![9001],
                },
            ],
            id_to_slot: BTreeMap::new(),
            truncated: BTreeMap::new(),
            search_limited: Vec::new(),
        };

        let paths = cgroup_watch_paths(Some(&rollup));
        assert_eq!(
            paths,
            BTreeMap::from([
                (PathBuf::from("/sys/fs/cgroup/system.slice"), None),
                (
                    PathBuf::from("/sys/fs/cgroup/custom.slice/custom.service"),
                    Some(9001),
                ),
            ])
        );
    }

    #[test]
    fn read_child_names_caps_entries_and_flags_truncation() {
        let dir = temp_dir("child-names");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..20 {
            fs::create_dir(dir.join(format!("d{i:02}"))).unwrap();
        }
        for i in 0..5 {
            fs::write(dir.join(format!("file{i}")), b"x").unwrap();
        }

        let capped = read_child_names(&dir, 10);
        assert!(capped.truncated);
        assert_eq!(capped.names.len(), 10);
        assert!(capped.names.windows(2).all(|w| w[0] < w[1]));
        assert!(capped.names.iter().all(|name| name.starts_with('d')));

        let exact = read_child_names(&dir, 20);
        assert!(!exact.truncated);
        assert_eq!(exact.names.len(), 20);
        assert_eq!(
            exact.names,
            (0..20).map(|i| format!("d{i:02}")).collect::<Vec<_>>()
        );

        let zero_nonempty = read_child_names(&dir, 0);
        assert!(zero_nonempty.truncated);
        assert!(zero_nonempty.names.is_empty());

        let empty_dir = dir.join("d00");
        let zero_empty = read_child_names(&empty_dir, 0);
        assert!(!zero_empty.truncated);
        assert!(zero_empty.names.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "netledger-collect-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }
}

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cgroup::{CgroupError, CgroupRollup, UnitSlot, flush_then_reset};
use crate::ledger::{self, LedgerError};
use crate::source::RawCounterSample;

pub const FLUSH_INTERVAL: Duration = Duration::from_secs(60);
pub const RESCAN_INTERVAL: Duration = Duration::from_secs(5);
pub const INOTIFY_RESCAN_DEBOUNCE: Duration = Duration::from_millis(500);
pub const HEALTH_FILE_NAME: &str = "collect-health.json";
pub const HEALTH_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectError {
    pub message: String,
}

impl CollectError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CollectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CollectError {}

impl From<CgroupError> for CollectError {
    fn from(err: CgroupError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<LedgerError> for CollectError {
    fn from(err: LedgerError) -> Self {
        Self::new(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BpfHealth {
    Off,
    Degraded,
    Ok,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectHealth {
    pub schema_version: u32,
    pub bpf: BpfHealth,
    pub reason: String,
    pub updated_at: String,
}

impl CollectHealth {
    pub fn new(bpf: BpfHealth, reason: impl Into<String>, updated_at: impl Into<String>) -> Self {
        Self {
            schema_version: HEALTH_SCHEMA_VERSION,
            bpf,
            reason: reason.into(),
            updated_at: updated_at.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupLayout {
    UnifiedV2,
    NotUnified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressHook {
    Clsact,
    Tcx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachDecision {
    Attach { ifindex: u32 },
    Degrade { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectWake {
    Tick,
    Rescan,
    Sigterm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracked {
    pub slot: u32,
    pub state: UnitSlot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub flush: bool,
    pub service_samples: Vec<RawCounterSample>,
    pub next_tracked: Vec<Tracked>,
    pub zero_slots: Vec<u32>,
}

pub fn kernel_at_least(release: &str, major: u64, minor: u64) -> bool {
    let head = release.split('-').next().unwrap_or(release);
    let mut parts = head.split('.');
    let parsed_major = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
    let parsed_minor = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
    (parsed_major, parsed_minor) >= (major, minor)
}

pub fn classify_cgroup(self_cgroup: &str, controllers_present: bool) -> CgroupLayout {
    if !controllers_present {
        return CgroupLayout::NotUnified;
    }
    let mut saw_line = false;
    for line in self_cgroup.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        saw_line = true;
        if !line.starts_with("0::") {
            return CgroupLayout::NotUnified;
        }
    }
    if saw_line {
        CgroupLayout::UnifiedV2
    } else {
        CgroupLayout::NotUnified
    }
}

pub fn select_egress(prefer_tcx: bool, release: &str) -> EgressHook {
    if prefer_tcx && kernel_at_least(release, 6, 6) {
        EgressHook::Tcx
    } else {
        EgressHook::Clsact
    }
}

pub(super) const EBPF_UNAVAILABLE_REASON: &str = "this netledger binary was built without eBPF support; install an eBPF-enabled build to enable service attribution";

pub fn decide_attach(
    ebpf_compiled: bool,
    kernel_release: &str,
    layout: CgroupLayout,
    primary_interface: &str,
    ifindex: u32,
) -> AttachDecision {
    if !ebpf_compiled {
        return AttachDecision::Degrade {
            reason: EBPF_UNAVAILABLE_REASON.to_string(),
        };
    }
    if !kernel_at_least(kernel_release, 5, 10) {
        return AttachDecision::Degrade {
            reason: format!("kernel {kernel_release} is below 5.10"),
        };
    }
    if layout != CgroupLayout::UnifiedV2 {
        return AttachDecision::Degrade {
            reason: "cgroup v2 unified hierarchy is not mounted".to_string(),
        };
    }
    if ifindex == 0 {
        return AttachDecision::Degrade {
            reason: format!(
                "primary interface '{primary_interface}' was not found or has no valid interface index; check the configured interface name and link state"
            ),
        };
    }
    AttachDecision::Attach { ifindex }
}

/// Stage labels for `bpf_attach::attach` error diagnostics.
#[cfg(any(test, feature = "ebpf"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachStage {
    ElfLoad,
    MapInit,
    CgroupIngressAttach,
    ClsactQdiscSetup,
    ClsactEgressAttach,
    TcxEgressAttach,
}

#[cfg(any(test, feature = "ebpf"))]
impl AttachStage {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::ElfLoad => "ELF load",
            Self::MapInit => "map initialization",
            Self::CgroupIngressAttach => "cgroup ingress attach",
            Self::ClsactQdiscSetup => "clsact qdisc setup",
            Self::ClsactEgressAttach => "clsact egress attach",
            Self::TcxEgressAttach => "TCX egress attach",
        }
    }
}

#[cfg(any(test, feature = "ebpf"))]
const ERRNO_EPERM: i32 = 1;
#[cfg(any(test, feature = "ebpf"))]
const ERRNO_ENOMEM: i32 = 12;
#[cfg(any(test, feature = "ebpf"))]
const ERRNO_ENODEV: i32 = 19;

#[cfg(any(test, feature = "ebpf"))]
fn errno_hint_from_code(errno: i32) -> Option<&'static str> {
    match errno {
        ERRNO_EPERM => Some(
            "check CAP_BPF, CAP_PERFMON, and CAP_NET_ADMIN capabilities (and LimitMEMLOCK=8M on Linux 5.10)",
        ),
        ERRNO_ENOMEM => Some("check LimitMEMLOCK=8M in the service unit"),
        ERRNO_ENODEV => Some("check that the primary interface exists and is up"),
        _ => None,
    }
}

#[cfg(any(test, feature = "ebpf"))]
fn find_errno_in_chain(err: &(dyn std::error::Error + 'static)) -> Option<i32> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(node) = current {
        if let Some(code) = node
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
        {
            return Some(code);
        }
        current = node.source();
    }
    None
}

#[cfg(any(test, feature = "ebpf"))]
fn find_errno_in_text(text: &str) -> Option<i32> {
    for (needle, code) in [
        ("(os error 1)", ERRNO_EPERM),
        ("(os error 12)", ERRNO_ENOMEM),
        ("(os error 19)", ERRNO_ENODEV),
    ] {
        if text.contains(needle) {
            return Some(code);
        }
    }
    None
}

#[cfg(any(test, feature = "ebpf"))]
pub(crate) fn format_attach_message(stage: AttachStage, detail: &str) -> String {
    format!("{}: {detail}", stage.label())
}

#[cfg(any(test, feature = "ebpf"))]
pub(crate) fn format_attach_error(
    stage: AttachStage,
    err: &(dyn std::error::Error + 'static),
) -> String {
    let chain = format_error_chain(err);
    let hint = find_errno_in_chain(err)
        .or_else(|| find_errno_in_text(&chain))
        .and_then(errno_hint_from_code);
    match hint {
        Some(hint) => format!("{}: {chain} (hint: {hint})", stage.label()),
        None => format!("{}: {chain}", stage.label()),
    }
}

/// Join `err` with each [`std::error::Error::source`] using `": "`.
///
/// An empty source, or one whose text is already a suffix of the message so
/// far, is not appended. `Display` on an `aya` syscall error omits the OS
/// errno, which is only available from `source()`.
#[cfg(any(test, feature = "ebpf"))]
pub(crate) fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut message = err.to_string();
    let mut current = err.source();
    while let Some(source) = current {
        let next = source.to_string();
        if !next.is_empty() && !message.ends_with(next.as_str()) {
            message.push_str(": ");
            message.push_str(&next);
        }
        current = source.source();
    }
    message
}

pub(super) fn should_flush(
    attached: bool,
    tracked: &[Tracked],
    wake: CollectWake,
    observed: &[Tracked],
) -> bool {
    match wake {
        CollectWake::Tick | CollectWake::Sigterm => true,
        CollectWake::Rescan => attached && generations_changed(tracked, observed),
    }
}

pub fn plan(
    attached: bool,
    tracked: &[Tracked],
    wake: CollectWake,
    observed: &[Tracked],
) -> Result<Step, CollectError> {
    if !should_flush(attached, tracked, wake, observed) {
        return Ok(Step {
            flush: false,
            service_samples: Vec::new(),
            next_tracked: tracked.to_vec(),
            zero_slots: Vec::new(),
        });
    }

    let flushed = if attached {
        service_flush(tracked, observed)?
    } else {
        ServiceFlush {
            samples: Vec::new(),
            tracked: tracked.to_vec(),
            zero_slots: Vec::new(),
        }
    };

    Ok(Step {
        flush: true,
        service_samples: flushed.samples,
        next_tracked: flushed.tracked,
        zero_slots: flushed.zero_slots,
    })
}

fn generations_changed(tracked: &[Tracked], observed: &[Tracked]) -> bool {
    if tracked.len() != observed.len() {
        return true;
    }
    tracked.iter().any(|prev| {
        observed
            .iter()
            .find(|next| next.state.unit == prev.state.unit)
            .is_none_or(|next| next.state.generation_id != prev.state.generation_id)
    })
}

struct ServiceFlush {
    samples: Vec<RawCounterSample>,
    tracked: Vec<Tracked>,
    zero_slots: Vec<u32>,
}

pub(super) fn apply_slot_totals(
    tracked: &mut [Tracked],
    totals: &[netledger_bpf_abi::SlotCounters],
) {
    for item in tracked {
        let Ok(index) = usize::try_from(item.slot) else {
            continue;
        };
        let Some(total) = totals.get(index) else {
            continue;
        };
        item.state.rx_bytes = total.rx;
        item.state.tx_bytes = total.tx;
    }
}

pub(super) const MAX_OVERFLOW_UNITS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct AdmitOverflow {
    pub(super) dropped: usize,
    pub(super) units: Vec<String>,
    pub(super) more_units: usize,
}

impl AdmitOverflow {
    pub(super) fn is_empty(&self) -> bool {
        self.dropped == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct AdmittedIds {
    pub(super) ids: Vec<(u64, u32)>,
    pub(super) overflow: AdmitOverflow,
}

pub(super) fn admit_ids(rollup: &CgroupRollup, cap: usize) -> AdmittedIds {
    let mut ids = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut overflow = AdmitOverflow::default();
    let mut overflow_seen = std::collections::BTreeSet::new();

    let mut consider = |id: u64, slot: u32, unit: &str| {
        if !seen.insert(id) {
            return;
        }
        if ids.len() < cap {
            ids.push((id, slot));
        } else {
            overflow.dropped += 1;
            if overflow_seen.insert(unit.to_string()) {
                if overflow.units.len() < MAX_OVERFLOW_UNITS {
                    overflow.units.push(unit.to_string());
                } else {
                    overflow.more_units += 1;
                }
            }
        }
    };

    for unit in &rollup.units {
        let Some(id) = unit.cgroup_ids.first().copied() else {
            continue;
        };
        consider(id, u32::from(unit.slot), &unit.unit);
    }
    for unit in &rollup.units {
        for id in unit.cgroup_ids.iter().copied().skip(1) {
            consider(id, u32::from(unit.slot), &unit.unit);
        }
    }
    AdmittedIds { ids, overflow }
}

fn service_flush(tracked: &[Tracked], observed: &[Tracked]) -> Result<ServiceFlush, CollectError> {
    let previous: Vec<UnitSlot> = tracked.iter().map(|item| item.state.clone()).collect();
    let current: Vec<UnitSlot> = observed.iter().map(|item| item.state.clone()).collect();
    let planned = flush_then_reset(&previous, &current)?;
    let mut zero_slots = Vec::new();
    for prev in tracked {
        let next = planned
            .slots
            .iter()
            .find(|slot| slot.unit == prev.state.unit);
        let changed = match next {
            None => true,
            Some(slot) => slot.generation_id != prev.state.generation_id,
        };
        if changed {
            zero_slots.push(prev.slot);
        }
    }
    let mut next_tracked = Vec::with_capacity(planned.slots.len());
    for slot in planned.slots {
        let index = observed
            .iter()
            .find(|item| item.state.unit == slot.unit)
            .map(|item| item.slot)
            .or_else(|| {
                tracked
                    .iter()
                    .find(|item| item.state.unit == slot.unit)
                    .map(|item| item.slot)
            });
        let Some(slot_index) = index else {
            continue;
        };
        next_tracked.push(Tracked {
            slot: slot_index,
            state: slot,
        });
    }
    Ok(ServiceFlush {
        samples: planned.samples,
        tracked: next_tracked,
        zero_slots,
    })
}

pub fn health_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HEALTH_FILE_NAME)
}

pub fn write_health(data_dir: &Path, health: &CollectHealth) -> Result<(), CollectError> {
    fs::create_dir_all(data_dir).map_err(|err| {
        CollectError::new(format!("failed to create '{}': {err}", data_dir.display()))
    })?;
    if health.schema_version != HEALTH_SCHEMA_VERSION {
        return Err(CollectError::new(format!(
            "unsupported collect-health schema_version {}",
            health.schema_version
        )));
    }
    ledger::atomic_write_json(&health_path(data_dir), health)?;
    Ok(())
}

pub fn read_health(data_dir: &Path) -> Result<CollectHealth, CollectError> {
    let path = health_path(data_dir);
    let text = fs::read_to_string(&path)
        .map_err(|err| CollectError::new(format!("failed to read '{}': {err}", path.display())))?;
    let health: CollectHealth = serde_json::from_str(&text)
        .map_err(|err| CollectError::new(format!("invalid collect-health.json: {err}")))?;
    if health.schema_version != HEALTH_SCHEMA_VERSION {
        return Err(CollectError::new(format!(
            "unsupported collect-health schema_version {}",
            health.schema_version
        )));
    }
    Ok(health)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf_account::ServiceCounters;
    use netledger_bpf_abi::SlotCounters;

    #[test]
    fn format_error_chain_keeps_errno_and_skips_duplicate_suffixes() {
        #[derive(Debug)]
        struct Msg {
            text: &'static str,
            source: Option<Box<dyn std::error::Error>>,
        }

        impl std::fmt::Display for Msg {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.text)
            }
        }

        impl std::error::Error for Msg {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source.as_deref()
            }
        }

        let einval = || std::io::Error::from_raw_os_error(22);
        let lone = Msg {
            text: "missing map",
            source: None,
        };
        assert_eq!(format_error_chain(&lone), "missing map");

        let syscall = Msg {
            text: "`bpf_link_create` failed",
            source: Some(Box::new(einval())),
        };
        assert_eq!(
            format_error_chain(&syscall),
            "`bpf_link_create` failed: Invalid argument (os error 22)"
        );

        let embedded = Msg {
            text: "attach failed: Invalid argument (os error 22)",
            source: Some(Box::new(einval())),
        };
        assert_eq!(
            format_error_chain(&embedded),
            "attach failed: Invalid argument (os error 22)"
        );

        let middle = Msg {
            text: "load returned Invalid argument (os error 22). verifier log empty",
            source: Some(Box::new(einval())),
        };
        assert_eq!(
            format_error_chain(&middle),
            "load returned Invalid argument (os error 22). verifier log empty: Invalid argument (os error 22)"
        );

        let deep = Msg {
            text: "netlink error",
            source: Some(Box::new(Msg {
                text: "`bpf_link_create` failed",
                source: Some(Box::new(einval())),
            })),
        };
        assert_eq!(
            format_error_chain(&deep),
            "netlink error: `bpf_link_create` failed: Invalid argument (os error 22)"
        );

        let skipped_middle = Msg {
            text: "wrapper: `bpf_link_create` failed",
            source: Some(Box::new(Msg {
                text: "`bpf_link_create` failed",
                source: Some(Box::new(einval())),
            })),
        };
        assert_eq!(
            format_error_chain(&skipped_middle),
            "wrapper: `bpf_link_create` failed: Invalid argument (os error 22)"
        );

        let empty_middle = Msg {
            text: "outer",
            source: Some(Box::new(Msg {
                text: "",
                source: Some(Box::new(einval())),
            })),
        };
        assert_eq!(
            format_error_chain(&empty_middle),
            "outer: Invalid argument (os error 22)"
        );
    }

    #[test]
    fn kernel_cgroup_and_egress_decisions() {
        assert!(kernel_at_least("5.10.0", 5, 10));
        assert!(kernel_at_least("6.8.0-51-generic", 5, 10));
        assert!(!kernel_at_least("5.9.17-1", 5, 10));
        assert!(kernel_at_least("6.6.0", 6, 6));
        assert!(!kernel_at_least("6.5.12", 6, 6));

        assert_eq!(
            classify_cgroup("0::/init.scope\n", true),
            CgroupLayout::UnifiedV2
        );
        assert_eq!(
            classify_cgroup("12:cpu,cpuacct:/\n0::/\n", true),
            CgroupLayout::NotUnified
        );
        assert_eq!(classify_cgroup("0::/\n", false), CgroupLayout::NotUnified);

        assert_eq!(select_egress(false, "6.8.0"), EgressHook::Clsact);
        assert_eq!(select_egress(true, "6.8.0"), EgressHook::Tcx);
        assert_eq!(select_egress(true, "5.15.0"), EgressHook::Clsact);

        let no_ebpf = decide_attach(false, "6.8.0", CgroupLayout::UnifiedV2, "eth0", 2);
        assert_eq!(
            no_ebpf,
            AttachDecision::Degrade {
                reason: EBPF_UNAVAILABLE_REASON.to_string(),
            }
        );
        if let AttachDecision::Degrade { reason } = no_ebpf {
            assert!(!reason.contains("ebpf feature not compiled"));
            assert!(reason.contains("eBPF"));
        }

        assert!(matches!(
            decide_attach(true, "5.4.0", CgroupLayout::UnifiedV2, "eth0", 2),
            AttachDecision::Degrade { .. }
        ));
        assert!(matches!(
            decide_attach(true, "6.8.0", CgroupLayout::NotUnified, "eth0", 2),
            AttachDecision::Degrade { .. }
        ));
        match decide_attach(true, "6.8.0", CgroupLayout::UnifiedV2, "eth99", 0) {
            AttachDecision::Degrade { reason } => {
                assert!(reason.contains("eth99"));
                assert!(!reason.contains("ifindex is unreadable"));
                assert!(reason.contains("interface name"));
            }
            AttachDecision::Attach { .. } => panic!("ifindex 0 must degrade"),
        }
        assert_eq!(
            decide_attach(true, "6.8.0", CgroupLayout::UnifiedV2, "eth0", 2),
            AttachDecision::Attach { ifindex: 2 }
        );
    }

    #[test]
    fn attach_errors_include_stage_labels_and_errno_hints() {
        #[derive(Debug)]
        struct Wrapped {
            text: &'static str,
            source: Option<Box<dyn std::error::Error + 'static>>,
        }

        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.text)
            }
        }

        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source.as_deref()
            }
        }

        let eperm = Wrapped {
            text: "`bpf_prog_load` failed",
            source: Some(Box::new(std::io::Error::from_raw_os_error(ERRNO_EPERM))),
        };
        let msg = format_attach_error(AttachStage::ElfLoad, &eperm);
        assert!(msg.starts_with("ELF load: "));
        assert!(msg.contains("CAP_BPF"));
        assert!(msg.contains("CAP_PERFMON"));
        assert!(msg.contains("CAP_NET_ADMIN"));
        assert!(msg.contains("LimitMEMLOCK=8M"));

        let enomem = Wrapped {
            text: "map create failed",
            source: Some(Box::new(std::io::Error::from_raw_os_error(ERRNO_ENOMEM))),
        };
        let msg = format_attach_error(AttachStage::MapInit, &enomem);
        assert!(msg.starts_with("map initialization: "));
        assert!(msg.contains("LimitMEMLOCK=8M"));

        let enodev = Wrapped {
            text: "netlink error",
            source: Some(Box::new(std::io::Error::from_raw_os_error(ERRNO_ENODEV))),
        };
        let msg = format_attach_error(AttachStage::ClsactQdiscSetup, &enodev);
        assert!(msg.starts_with("clsact qdisc setup: "));
        assert!(msg.contains("primary interface"));

        let einval = std::io::Error::from_raw_os_error(22);
        let msg = format_attach_error(AttachStage::CgroupIngressAttach, &einval);
        assert!(msg.starts_with("cgroup ingress attach: "));
        assert!(!msg.contains("(hint:"));

        let text_only = Wrapped {
            text: "syscall failed: Operation not permitted (os error 1)",
            source: None,
        };
        let msg = format_attach_error(AttachStage::ClsactEgressAttach, &text_only);
        assert!(msg.starts_with("clsact egress attach: "));
        assert!(msg.contains("CAP_BPF"));

        let tcx_msg = format_attach_message(AttachStage::TcxEgressAttach, "missing program");
        assert_eq!(tcx_msg, "TCX egress attach: missing program");
    }

    #[test]
    fn destroyed_unit_flushes_the_live_map_total() {
        let mut tracked = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 10,
                rx_bytes: 100,
                tx_bytes: 4,
            },
        }];
        let mut totals = [SlotCounters::default(); 32];
        totals[0] = SlotCounters { rx: 140, tx: 9 };
        apply_slot_totals(&mut tracked, &totals);
        let step = plan(true, &tracked, CollectWake::Rescan, &[]).unwrap();
        assert!(step.flush);
        assert_eq!(step.service_samples[0].generation_id, 10);
        assert_eq!(step.service_samples[0].rx_bytes, 140);
        assert_eq!(step.service_samples[0].tx_bytes, 9);
        assert!(step.next_tracked.is_empty());
        assert_eq!(step.zero_slots, vec![0]);
    }

    #[test]
    fn admit_ids_keeps_every_unit_root_before_descendants() {
        let rollup = CgroupRollup {
            units: vec![
                crate::cgroup::UnitRollup {
                    slot: 0,
                    unit: "edge-proxy.service".to_string(),
                    generation_id: Some(1),
                    rel_path: None,
                    depth: 2,
                    cgroup_ids: vec![1, 11, 12],
                },
                crate::cgroup::UnitRollup {
                    slot: 1,
                    unit: "app.service".to_string(),
                    generation_id: Some(2),
                    rel_path: None,
                    depth: 2,
                    cgroup_ids: vec![2, 21],
                },
            ],
            id_to_slot: std::collections::BTreeMap::new(),
            truncated: std::collections::BTreeMap::new(),
            search_limited: Vec::new(),
        };
        let admitted = admit_ids(&rollup, 3);
        assert_eq!(admitted.ids, vec![(1, 0), (2, 1), (11, 0)]);
        assert_eq!(admitted.overflow.dropped, 2);
        assert_eq!(
            admitted.overflow.units,
            vec!["edge-proxy.service", "app.service"]
        );
        assert_eq!(admitted.overflow.more_units, 0);
    }

    #[test]
    fn admit_ids_reports_exact_overflow_past_cgroup_map_cap() {
        let cap = netledger_bpf_abi::CGROUP_MAP_CAP as usize;
        // 5 units x 60 ids = 300 unique ids -> 44 dropped past CGROUP_MAP_CAP (256).
        let units = (0..5u16)
            .map(|slot| {
                let base = u64::from(slot + 1) * 1_000;
                let cgroup_ids: Vec<u64> = (0..60u64).map(|offset| base + offset).collect();
                crate::cgroup::UnitRollup {
                    slot,
                    unit: format!("svc-{slot}.service"),
                    generation_id: Some(base),
                    rel_path: None,
                    depth: 2,
                    cgroup_ids,
                }
            })
            .collect();
        let rollup = CgroupRollup {
            units,
            id_to_slot: std::collections::BTreeMap::new(),
            truncated: std::collections::BTreeMap::new(),
            search_limited: Vec::new(),
        };
        let admitted = admit_ids(&rollup, cap);
        assert_eq!(admitted.ids.len(), cap);
        assert_eq!(admitted.overflow.dropped, 300 - cap);
        // Pass 1 admits all 5 roots (5 ids). Pass 2 admits 59 descendants each for svc-0..=svc-3
        // (5 + 236 = 241), then 15 descendants of svc-4 (256), dropping the remaining 44 of svc-4.
        assert_eq!(admitted.overflow.units, vec!["svc-4.service"]);
        assert_eq!(admitted.overflow.more_units, 0);
    }

    #[test]
    fn admit_ids_bounds_overflow_units_and_deduplicates_ids() {
        let units = (0..12u16)
            .map(|slot| {
                let base = u64::from(slot + 1) * 100;
                // Include a duplicate id (999) across units so duplicates are not double-counted.
                crate::cgroup::UnitRollup {
                    slot,
                    unit: format!("u{slot:02}.service"),
                    generation_id: Some(base),
                    rel_path: None,
                    depth: 2,
                    cgroup_ids: vec![base, base + 1, 999],
                }
            })
            .collect();
        let rollup = CgroupRollup {
            units,
            id_to_slot: std::collections::BTreeMap::new(),
            truncated: std::collections::BTreeMap::new(),
            search_limited: Vec::new(),
        };
        // 12 roots + 12 unique descendants + 1 shared id (999) = 25 unique ids total.
        // Cap = 2 admits only u00 and u01 roots, dropping 23 unique ids across all 12 units.
        let admitted = admit_ids(&rollup, 2);
        assert_eq!(admitted.ids, vec![(100, 0), (200, 1)]);
        assert_eq!(admitted.overflow.dropped, 23);
        assert_eq!(admitted.overflow.units.len(), MAX_OVERFLOW_UNITS);
        assert_eq!(admitted.overflow.more_units, 12 - MAX_OVERFLOW_UNITS);
    }

    #[test]
    fn per_cpu_sum_is_the_service_sample_on_a_tick() {
        let mut maps = ServiceCounters::new(2, 2);
        maps.insert_cgroup(10, 0).unwrap();
        maps.account_ingress(0, &crate::bpf_account::Packet::new(10, 2, 10));
        maps.account_egress(1, &crate::bpf_account::Packet::new(7, 2, 10));
        let summed = maps.sum();
        let observed = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 4,
                rx_bytes: summed[0].rx,
                tx_bytes: summed[0].tx,
            },
        }];
        let step = plan(true, &[], CollectWake::Tick, &observed).unwrap();
        assert_eq!(step.service_samples.len(), 1);
        assert_eq!(step.service_samples[0].rx_bytes, 10);
        assert_eq!(step.service_samples[0].tx_bytes, 7);
        assert_eq!(summed[0], SlotCounters { rx: 10, tx: 7 });
    }

    #[test]
    fn should_flush_only_triggers_rescan_when_attached_and_generations_change() {
        let tracked = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 10,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        }];
        let unchanged = tracked.clone();
        let restarted = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 11,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        }];

        assert!(should_flush(false, &tracked, CollectWake::Tick, &unchanged));
        assert!(should_flush(
            false,
            &tracked,
            CollectWake::Sigterm,
            &unchanged
        ));
        assert!(!should_flush(
            false,
            &tracked,
            CollectWake::Rescan,
            &restarted
        ));
        assert!(!should_flush(
            true,
            &tracked,
            CollectWake::Rescan,
            &unchanged
        ));
        assert!(should_flush(
            true,
            &tracked,
            CollectWake::Rescan,
            &restarted
        ));
    }
}

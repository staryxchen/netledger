//! Load and attach the embedded service counters.
//!
//! This module is compiled only with `--features ebpf`. The default egress hook is
//! clsact. tcx is selected only when the caller asks for it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::mem::size_of;
use std::os::fd::AsFd;

use aya::Ebpf;
use aya::Pod;
use aya::maps::{Array, HashMap, PerCpuArray, PerCpuValues};
use aya::programs::cgroup_skb::CgroupSkbLink;
use aya::programs::tc::SchedClassifierLink;
use aya::programs::{
    CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, LinkOrder, SchedClassifier, TcAttach,
    TcAttachType,
    tc::{self, NlOptions, TcError, TcHandle},
};
use netledger_bpf_abi::{SLOT_LEN, SlotCounters};

use crate::collect::{AttachStage, EgressHook, format_attach_error, format_attach_message};
use crate::ebpf_embed;

const CLS_PRIORITY: u16 = 0x4E4C;
const EEXIST: i32 = 17;

fn error_chain(err: &impl std::error::Error) -> String {
    crate::collect::format_error_chain(err)
}

fn is_missing_key_error(err: &aya::maps::MapError) -> bool {
    match err {
        aya::maps::MapError::KeyNotFound | aya::maps::MapError::ElementNotFound => true,
        aya::maps::MapError::SyscallError(syscall) => {
            syscall.io_error.kind() == std::io::ErrorKind::NotFound
        }
        aya::maps::MapError::IoError(io_err) => io_err.kind() == std::io::ErrorKind::NotFound,
        _ => false,
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MapCounters {
    rx: u64,
    tx: u64,
}

// Two native u64 fields, no padding.
unsafe impl Pod for MapCounters {}

const _: () = assert!(size_of::<MapCounters>() == size_of::<SlotCounters>());

pub struct AttachHandle {
    ebpf: Ebpf,
    ingress: Option<CgroupSkbLink>,
    egress: Option<SchedClassifierLink>,
    ifindex: u32,
    slot_count: usize,
    nr_cpus: usize,
    known_ids: BTreeMap<u64, u32>,
}

impl AttachHandle {
    pub fn sums(&self) -> Result<[SlotCounters; SLOT_LEN], String> {
        let mut total = [SlotCounters::default(); SLOT_LEN];
        if self.slot_count == 0 {
            return Ok(total);
        }
        let map = self.ebpf.map("COUNTERS").ok_or("missing COUNTERS map")?;
        let counters: PerCpuArray<_, MapCounters> =
            PerCpuArray::try_from(map).map_err(|err| error_chain(&err))?;
        for (index, slot) in total.iter_mut().take(self.slot_count).enumerate() {
            let key = u32::try_from(index).unwrap_or(u32::MAX);
            let values = counters.get(&key, 0).map_err(|err| error_chain(&err))?;
            for value in values.iter() {
                slot.rx = slot.rx.wrapping_add(value.rx);
                slot.tx = slot.tx.wrapping_add(value.tx);
            }
        }
        Ok(total)
    }

    pub fn zero_slot(&mut self, slot: u32) -> Result<(), String> {
        let zeros = vec![MapCounters::default(); self.nr_cpus];
        let values = PerCpuValues::try_from(zeros).map_err(|err| error_chain(&err))?;
        let map = self
            .ebpf
            .map_mut("COUNTERS")
            .ok_or("missing COUNTERS map")?;
        let mut counters: PerCpuArray<_, MapCounters> =
            PerCpuArray::try_from(map).map_err(|err| error_chain(&err))?;
        counters
            .set(slot, values, 0)
            .map_err(|err| error_chain(&err))
    }

    pub fn ifindex(&self) -> u32 {
        self.ifindex
    }

    pub fn set_slot_count(&mut self, slot_count: usize) {
        self.slot_count = slot_count.min(SLOT_LEN);
    }

    pub fn remove_stale_ids(
        &mut self,
        active_ids: &[(u64, u32)],
        reset_slots: &[u32],
        preserve_slots: &[u32],
    ) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("CGROUP_SLOTS")
            .ok_or("missing CGROUP_SLOTS map")?;
        let mut slots: HashMap<_, u64, u32> =
            HashMap::try_from(map).map_err(|err| error_chain(&err))?;
        remove_stale_ids_with(
            &mut self.known_ids,
            active_ids,
            reset_slots,
            preserve_slots,
            |id| match slots.remove(&id) {
                Ok(()) => Ok(()),
                Err(err) if is_missing_key_error(&err) => Ok(()),
                Err(err) => Err(error_chain(&err)),
            },
        )
    }

    pub fn insert_ids(&mut self, active_ids: &[(u64, u32)]) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("CGROUP_SLOTS")
            .ok_or("missing CGROUP_SLOTS map")?;
        let mut slots: HashMap<_, u64, u32> =
            HashMap::try_from(map).map_err(|err| error_chain(&err))?;
        insert_ids_with(&mut self.known_ids, active_ids, |id, slot| {
            slots.insert(&id, &slot, 0).map_err(|err| error_chain(&err))
        })
    }
}

fn remove_stale_ids_with<F>(
    known_ids: &mut BTreeMap<u64, u32>,
    active_ids: &[(u64, u32)],
    reset_slots: &[u32],
    preserve_slots: &[u32],
    mut remove: F,
) -> Result<(), String>
where
    F: FnMut(u64) -> Result<(), String>,
{
    let active_set: BTreeSet<(u64, u32)> = active_ids.iter().copied().collect();
    let reset_set: BTreeSet<u32> = reset_slots.iter().copied().collect();
    let preserve_set: BTreeSet<u32> = preserve_slots.iter().copied().collect();

    let mut failed: Option<String> = None;
    known_ids.retain(|&id, &mut slot| {
        if preserve_set.contains(&slot) && !reset_set.contains(&slot) {
            return true;
        }
        let stale = !active_set.contains(&(id, slot)) || reset_set.contains(&slot);
        if !stale {
            return true;
        }
        match remove(id) {
            Ok(()) => false,
            Err(err) => {
                if failed.is_none() {
                    failed = Some(err);
                }
                true
            }
        }
    });

    match failed {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn insert_ids_with<F>(
    known_ids: &mut BTreeMap<u64, u32>,
    active_ids: &[(u64, u32)],
    mut insert: F,
) -> Result<(), String>
where
    F: FnMut(u64, u32) -> Result<(), String>,
{
    for &(id, slot) in active_ids {
        match known_ids.get(&id) {
            // Skip unchanged entries and avoid overwriting preserved or un-evicted slot conflicts.
            Some(_) => continue,
            None => {
                insert(id, slot)?;
                known_ids.insert(id, slot);
            }
        }
    }
    Ok(())
}

impl Drop for AttachHandle {
    fn drop(&mut self) {
        self.egress.take();
        self.ingress.take();
    }
}

pub fn attach(
    ifindex: u32,
    slot_count: usize,
    ids: &[(u64, u32)],
    hook: EgressHook,
) -> Result<AttachHandle, String> {
    let mut ebpf = Ebpf::load(ebpf_embed::embedded_elf())
        .map_err(|err| format_attach_error(AttachStage::ElfLoad, &err))?;
    let nr_cpus = aya::util::nr_cpus()
        .map_err(|(_, err)| format_attach_error(AttachStage::ElfLoad, &err))?
        .get() as usize;
    set_ifindex(&mut ebpf, ifindex)?;
    insert_ids(&mut ebpf, ids)?;
    let mut handle = AttachHandle {
        ebpf,
        ingress: None,
        egress: None,
        ifindex,
        slot_count: slot_count.min(SLOT_LEN),
        nr_cpus,
        known_ids: ids.iter().copied().collect(),
    };
    handle.ingress = Some(attach_ingress(&mut handle.ebpf)?);
    match hook {
        EgressHook::Clsact => {
            ensure_clsact(ifindex)?;
            handle.egress = Some(attach_clsact(&mut handle.ebpf, ifindex)?);
        }
        EgressHook::Tcx => {
            handle.egress = Some(attach_tcx(&mut handle.ebpf, ifindex)?);
        }
    }
    Ok(handle)
}

fn set_ifindex(ebpf: &mut Ebpf, ifindex: u32) -> Result<(), String> {
    let map = ebpf.map_mut("PRIMARY_IFINDEX").ok_or_else(|| {
        format_attach_message(AttachStage::MapInit, "missing PRIMARY_IFINDEX map")
    })?;
    let mut array: Array<_, u32> =
        Array::try_from(map).map_err(|err| format_attach_error(AttachStage::MapInit, &err))?;
    array
        .set(0, &ifindex, 0)
        .map_err(|err| format_attach_error(AttachStage::MapInit, &err))
}

fn insert_ids(ebpf: &mut Ebpf, ids: &[(u64, u32)]) -> Result<(), String> {
    let map = ebpf
        .map_mut("CGROUP_SLOTS")
        .ok_or_else(|| format_attach_message(AttachStage::MapInit, "missing CGROUP_SLOTS map"))?;
    let mut slots: HashMap<_, u64, u32> =
        HashMap::try_from(map).map_err(|err| format_attach_error(AttachStage::MapInit, &err))?;
    for (id, slot) in ids {
        slots
            .insert(id, slot, 0)
            .map_err(|err| format_attach_error(AttachStage::MapInit, &err))?;
    }
    Ok(())
}

fn attach_ingress(ebpf: &mut Ebpf) -> Result<CgroupSkbLink, String> {
    let cgroup = File::open("/sys/fs/cgroup")
        .map_err(|err| format_attach_error(AttachStage::CgroupIngressAttach, &err))?;
    let program = ebpf.program_mut("netledger_ingress").ok_or_else(|| {
        format_attach_message(
            AttachStage::CgroupIngressAttach,
            "missing netledger_ingress program",
        )
    })?;
    let program: &mut CgroupSkb =
        program
            .try_into()
            .map_err(|err: aya::programs::ProgramError| {
                format_attach_error(AttachStage::CgroupIngressAttach, &err)
            })?;
    program
        .load()
        .map_err(|err| format_attach_error(AttachStage::CgroupIngressAttach, &err))?;
    // bpf_link_create on Linux >= 5.7 rejects every link_create.flags value,
    // including BPF_F_ALLOW_MULTI, with -EINVAL. cgroup_bpf_link_attach ORs
    // that flag itself, so Single (flags = 0) is the only mode the link
    // accepts, and other programs can still attach beside this one.
    let id = program
        .attach(
            cgroup.as_fd(),
            CgroupSkbAttachType::Ingress,
            CgroupAttachMode::Single,
        )
        .map_err(|err| format_attach_error(AttachStage::CgroupIngressAttach, &err))?;
    program
        .take_link(id)
        .map_err(|err| format_attach_error(AttachStage::CgroupIngressAttach, &err))
}

fn ensure_clsact(ifindex: u32) -> Result<bool, String> {
    match tc::qdisc_add_clsact(ifindex) {
        Ok(()) => Ok(true),
        Err(TcError::NetlinkError(err)) if err.raw_os_error() == Some(EEXIST) => Ok(false),
        Err(err) => Err(format_attach_error(AttachStage::ClsactQdiscSetup, &err)),
    }
}

fn attach_clsact(ebpf: &mut Ebpf, ifindex: u32) -> Result<SchedClassifierLink, String> {
    let _ = tc::qdisc_detach_program(ifindex, TcAttachType::Egress.into(), "netledger_egress");
    let program = ebpf.program_mut("netledger_egress").ok_or_else(|| {
        format_attach_message(
            AttachStage::ClsactEgressAttach,
            "missing netledger_egress program",
        )
    })?;
    let program: &mut SchedClassifier =
        program
            .try_into()
            .map_err(|err: aya::programs::ProgramError| {
                format_attach_error(AttachStage::ClsactEgressAttach, &err)
            })?;
    program
        .load()
        .map_err(|err| format_attach_error(AttachStage::ClsactEgressAttach, &err))?;
    let id = program
        .attach(
            ifindex,
            TcAttach::Netlink {
                parent: TcAttachType::Egress.into(),
                options: NlOptions {
                    priority: CLS_PRIORITY,
                    handle: TcHandle::new(0, 1),
                    classid: None,
                },
            },
        )
        .map_err(|err| format_attach_error(AttachStage::ClsactEgressAttach, &err))?;
    program
        .take_link(id)
        .map_err(|err| format_attach_error(AttachStage::ClsactEgressAttach, &err))
}

fn attach_tcx(ebpf: &mut Ebpf, ifindex: u32) -> Result<SchedClassifierLink, String> {
    let program = ebpf.program_mut("netledger_egress").ok_or_else(|| {
        format_attach_message(
            AttachStage::TcxEgressAttach,
            "missing netledger_egress program",
        )
    })?;
    let program: &mut SchedClassifier =
        program
            .try_into()
            .map_err(|err: aya::programs::ProgramError| {
                format_attach_error(AttachStage::TcxEgressAttach, &err)
            })?;
    program
        .load()
        .map_err(|err| format_attach_error(AttachStage::TcxEgressAttach, &err))?;
    let id = program
        .attach(
            ifindex,
            TcAttach::Tcx {
                attach_type: TcAttachType::Egress,
                order: LinkOrder::default(),
            },
        )
        .map_err(|err| format_attach_error(AttachStage::TcxEgressAttach, &err))?;
    program
        .take_link(id)
        .map_err(|err| format_attach_error(AttachStage::TcxEgressAttach, &err))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use netledger_bpf_abi::CGROUP_MAP_CAP;

    use super::{insert_ids_with, is_missing_key_error, remove_stale_ids_with};

    #[test]
    fn steady_state_flush_issues_zero_map_updates_or_removals() {
        let active: Vec<(u64, u32)> = (0..u64::from(CGROUP_MAP_CAP))
            .map(|i| (10_000 + i, (i % 32) as u32))
            .collect();
        let mut known: BTreeMap<u64, u32> = active.iter().copied().collect();

        let mut remove_calls = 0usize;
        remove_stale_ids_with(&mut known, &active, &[], &[], |_| {
            remove_calls += 1;
            Ok(())
        })
        .expect("steady-state remove should succeed");

        let mut insert_calls = 0usize;
        insert_ids_with(&mut known, &active, |_, _| {
            insert_calls += 1;
            Ok(())
        })
        .expect("steady-state insert should succeed");

        assert_eq!(remove_calls, 0);
        assert_eq!(insert_calls, 0);
        assert_eq!(known.len(), CGROUP_MAP_CAP as usize);
    }

    #[test]
    fn sync_applies_only_additions_and_removals() {
        let mut known = BTreeMap::from([(10, 0), (20, 1), (30, 2)]);
        let active = vec![(20, 1), (40, 3), (50, 4)];

        let mut removed = Vec::new();
        remove_stale_ids_with(&mut known, &active, &[], &[], |id| {
            removed.push(id);
            Ok(())
        })
        .expect("remove should succeed");

        let mut inserted = Vec::new();
        insert_ids_with(&mut known, &active, |id, slot| {
            inserted.push((id, slot));
            Ok(())
        })
        .expect("insert should succeed");

        assert_eq!(removed, vec![10, 30]);
        assert_eq!(inserted, vec![(40, 3), (50, 4)]);
        assert_eq!(known, BTreeMap::from([(20, 1), (40, 3), (50, 4)]));
    }

    #[test]
    fn reset_slots_override_preserve_slots_and_preserve_keeps_absent_ids() {
        // id 10 (slot 0): absent from active, preserved -> keep
        // id 20 (slot 1): present in active, both preserved and reset -> remove (reset wins)
        // id 30 (slot 2): present in active, reset only -> remove
        // id 40 (slot 3): present in active, neither -> keep
        let mut known = BTreeMap::from([(10, 0), (20, 1), (30, 2), (40, 3)]);
        let active = vec![(20, 1), (30, 2), (40, 3)];

        let mut removed = Vec::new();
        remove_stale_ids_with(&mut known, &active, &[1, 2], &[0, 1], |id| {
            removed.push(id);
            Ok(())
        })
        .expect("remove should succeed");

        assert_eq!(removed, vec![20, 30]);
        assert_eq!(known, BTreeMap::from([(10, 0), (40, 3)]));
    }

    #[test]
    fn insert_skips_slot_conflicts_and_duplicate_active_ids() {
        // id 10 is already mapped to slot 0 (e.g. preserved or un-evicted).
        // active_ids tries to map id 10 to slot 5 -> must skip without overwriting.
        // active_ids also has duplicate id 20 -> only first insertion runs.
        let mut known = BTreeMap::from([(10, 0)]);
        let active = vec![(10, 5), (20, 1), (20, 1), (20, 2)];

        let mut inserted = Vec::new();
        insert_ids_with(&mut known, &active, |id, slot| {
            inserted.push((id, slot));
            Ok(())
        })
        .expect("insert should succeed");

        assert_eq!(inserted, vec![(20, 1)]);
        assert_eq!(known, BTreeMap::from([(10, 0), (20, 1)]));
    }

    #[test]
    fn remove_partial_failure_keeps_failed_keys_and_retries_cleanly() {
        let mut known = BTreeMap::from([(10, 0), (20, 1), (30, 2), (40, 3)]);
        let active = vec![(40, 3)];

        let mut attempts = Vec::new();
        let err = remove_stale_ids_with(&mut known, &active, &[], &[], |id| {
            attempts.push(id);
            match id {
                10 => Err("first failure".to_string()),
                30 => Err("second failure".to_string()),
                _ => Ok(()),
            }
        })
        .expect_err("partial failure should return first error");

        assert_eq!(err, "first failure");
        assert_eq!(attempts, vec![10, 20, 30]);
        // 20 was removed; 10 and 30 remain for retry; 40 is still active.
        assert_eq!(known, BTreeMap::from([(10, 0), (30, 2), (40, 3)]));

        // Retry succeeds and removes only the previously failed keys.
        let mut retry_attempts = Vec::new();
        remove_stale_ids_with(&mut known, &active, &[], &[], |id| {
            retry_attempts.push(id);
            Ok(())
        })
        .expect("retry should succeed");

        assert_eq!(retry_attempts, vec![10, 30]);
        assert_eq!(known, BTreeMap::from([(40, 3)]));
    }

    #[test]
    fn insert_partial_failure_stops_early_and_retries_remaining_keys() {
        let mut known = BTreeMap::from([(10, 0)]);
        let active = vec![(10, 0), (20, 1), (30, 2), (40, 3)];

        let mut attempts = Vec::new();
        let err = insert_ids_with(&mut known, &active, |id, slot| {
            attempts.push((id, slot));
            if id == 30 {
                Err("map full".to_string())
            } else {
                Ok(())
            }
        })
        .expect_err("insert failure should abort");

        assert_eq!(err, "map full");
        // 10 was skipped, 20 succeeded, 30 failed, 40 was not attempted.
        assert_eq!(attempts, vec![(20, 1), (30, 2)]);
        assert_eq!(known, BTreeMap::from([(10, 0), (20, 1)]));

        // Retry inserts only 30 and 40.
        let mut retry_attempts = Vec::new();
        insert_ids_with(&mut known, &active, |id, slot| {
            retry_attempts.push((id, slot));
            Ok(())
        })
        .expect("retry should succeed");

        assert_eq!(retry_attempts, vec![(30, 2), (40, 3)]);
        assert_eq!(known, BTreeMap::from([(10, 0), (20, 1), (30, 2), (40, 3)]));
    }

    #[test]
    fn missing_key_errors_are_recognized() {
        assert!(is_missing_key_error(&aya::maps::MapError::KeyNotFound));
        assert!(is_missing_key_error(&aya::maps::MapError::ElementNotFound));
        assert!(is_missing_key_error(&aya::maps::MapError::IoError(
            std::io::Error::from(std::io::ErrorKind::NotFound)
        )));
        assert!(!is_missing_key_error(&aya::maps::MapError::IoError(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        )));
    }
}

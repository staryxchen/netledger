//! Load and attach the embedded service counters.
//!
//! This module is compiled only with `--features ebpf`. The default egress hook is
//! clsact. tcx is selected only when the caller asks for it.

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

use crate::collect::EgressHook;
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
    known_ids: Vec<(u64, u32)>,
}

impl AttachHandle {
    pub fn sums(&self) -> Result<[SlotCounters; SLOT_LEN], String> {
        let map = self.ebpf.map("COUNTERS").ok_or("missing COUNTERS map")?;
        let counters: PerCpuArray<_, MapCounters> =
            PerCpuArray::try_from(map).map_err(|err| error_chain(&err))?;
        let mut total = [SlotCounters::default(); SLOT_LEN];
        for (index, slot) in total.iter_mut().enumerate() {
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
        let cpus = aya::util::nr_cpus().map_err(|(_, err)| error_chain(&err))?;
        let zeros = vec![MapCounters::default(); cpus.get() as usize];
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

    pub fn remove_stale_ids(
        &mut self,
        active_ids: &[(u64, u32)],
        reset_slots: &[u32],
        preserve_slots: &[u32],
    ) -> Result<(), String> {
        let (kept, failed) = {
            let map = self
                .ebpf
                .map_mut("CGROUP_SLOTS")
                .ok_or("missing CGROUP_SLOTS map")?;
            let mut slots: HashMap<_, u64, u32> =
                HashMap::try_from(map).map_err(|err| error_chain(&err))?;
            let mut kept = Vec::with_capacity(self.known_ids.len());
            let mut failed: Option<String> = None;
            for &(id, slot) in &self.known_ids {
                if preserve_slots.contains(&slot) && !reset_slots.contains(&slot) {
                    kept.push((id, slot));
                    continue;
                }
                let stale = !active_ids.contains(&(id, slot)) || reset_slots.contains(&slot);
                if !stale {
                    kept.push((id, slot));
                    continue;
                }
                match slots.remove(&id) {
                    Ok(()) => {}
                    Err(err) if is_missing_key_error(&err) => {}
                    Err(err) => {
                        kept.push((id, slot));
                        if failed.is_none() {
                            failed = Some(error_chain(&err));
                        }
                    }
                }
            }
            (kept, failed)
        };
        self.known_ids = kept;
        match failed {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn insert_ids(&mut self, active_ids: &[(u64, u32)]) -> Result<(), String> {
        let (known, failed) = {
            let map = self
                .ebpf
                .map_mut("CGROUP_SLOTS")
                .ok_or("missing CGROUP_SLOTS map")?;
            let mut slots: HashMap<_, u64, u32> =
                HashMap::try_from(map).map_err(|err| error_chain(&err))?;
            let mut known = self.known_ids.clone();
            let mut failed = None;
            for &(id, slot) in active_ids {
                if known
                    .iter()
                    .any(|&(known_id, known_slot)| known_id == id && known_slot != slot)
                {
                    continue;
                }
                if let Err(err) = slots.insert(&id, &slot, 0) {
                    failed = Some(error_chain(&err));
                    break;
                }
                if !known.contains(&(id, slot)) {
                    known.push((id, slot));
                }
            }
            (known, failed)
        };
        self.known_ids = known;
        match failed {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Drop for AttachHandle {
    fn drop(&mut self) {
        self.egress.take();
        self.ingress.take();
    }
}

pub fn attach(ifindex: u32, ids: &[(u64, u32)], hook: EgressHook) -> Result<AttachHandle, String> {
    let mut ebpf = Ebpf::load(ebpf_embed::embedded_elf()).map_err(|err| error_chain(&err))?;
    set_ifindex(&mut ebpf, ifindex)?;
    insert_ids(&mut ebpf, ids)?;
    let mut handle = AttachHandle {
        ebpf,
        ingress: None,
        egress: None,
        ifindex,
        known_ids: ids.to_vec(),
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
    let map = ebpf
        .map_mut("PRIMARY_IFINDEX")
        .ok_or("missing PRIMARY_IFINDEX map")?;
    let mut array: Array<_, u32> = Array::try_from(map).map_err(|err| error_chain(&err))?;
    array.set(0, &ifindex, 0).map_err(|err| error_chain(&err))
}

fn insert_ids(ebpf: &mut Ebpf, ids: &[(u64, u32)]) -> Result<(), String> {
    let map = ebpf
        .map_mut("CGROUP_SLOTS")
        .ok_or("missing CGROUP_SLOTS map")?;
    let mut slots: HashMap<_, u64, u32> =
        HashMap::try_from(map).map_err(|err| error_chain(&err))?;
    for (id, slot) in ids {
        slots.insert(id, slot, 0).map_err(|err| error_chain(&err))?;
    }
    Ok(())
}

fn attach_ingress(ebpf: &mut Ebpf) -> Result<CgroupSkbLink, String> {
    let cgroup = File::open("/sys/fs/cgroup").map_err(|err| error_chain(&err))?;
    let program = ebpf
        .program_mut("netledger_ingress")
        .ok_or("missing netledger_ingress program")?;
    let program: &mut CgroupSkb = program
        .try_into()
        .map_err(|err: aya::programs::ProgramError| error_chain(&err))?;
    program.load().map_err(|err| error_chain(&err))?;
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
        .map_err(|err| error_chain(&err))?;
    program.take_link(id).map_err(|err| error_chain(&err))
}

fn ensure_clsact(ifindex: u32) -> Result<bool, String> {
    match tc::qdisc_add_clsact(ifindex) {
        Ok(()) => Ok(true),
        Err(TcError::NetlinkError(err)) if err.raw_os_error() == Some(EEXIST) => Ok(false),
        Err(err) => Err(error_chain(&err)),
    }
}

fn attach_clsact(ebpf: &mut Ebpf, ifindex: u32) -> Result<SchedClassifierLink, String> {
    let _ = tc::qdisc_detach_program(ifindex, TcAttachType::Egress.into(), "netledger_egress");
    let program = ebpf
        .program_mut("netledger_egress")
        .ok_or("missing netledger_egress program")?;
    let program: &mut SchedClassifier = program
        .try_into()
        .map_err(|err: aya::programs::ProgramError| error_chain(&err))?;
    program.load().map_err(|err| error_chain(&err))?;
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
        .map_err(|err| error_chain(&err))?;
    program.take_link(id).map_err(|err| error_chain(&err))
}

fn attach_tcx(ebpf: &mut Ebpf, ifindex: u32) -> Result<SchedClassifierLink, String> {
    let program = ebpf
        .program_mut("netledger_egress")
        .ok_or("missing netledger_egress program")?;
    let program: &mut SchedClassifier = program
        .try_into()
        .map_err(|err: aya::programs::ProgramError| error_chain(&err))?;
    program.load().map_err(|err| error_chain(&err))?;
    let id = program
        .attach(
            ifindex,
            TcAttach::Tcx {
                attach_type: TcAttachType::Egress,
                order: LinkOrder::default(),
            },
        )
        .map_err(|err| error_chain(&err))?;
    program.take_link(id).map_err(|err| error_chain(&err))
}

#![no_std]
#![no_main]

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::{__sk_buff, BPF_F_RDONLY_PROG, TC_ACT_OK};
use aya_ebpf::helpers::generated::{bpf_skb_ancestor_cgroup_id, bpf_skb_cgroup_id};
use aya_ebpf::macros::{cgroup_skb, classifier, map};
use aya_ebpf::maps::{Array, HashMap, PerCpuArray};
use aya_ebpf::programs::{SkBuffContext, TcContext};
use netledger_bpf_abi::{
    ANCESTOR_WALK_LIMIT, BPF_F_RDONLY_PROG as ABI_RDONLY_PROG, CGROUP_MAP_CAP, CGROUP_SKB_ALLOW,
    CONFIG_MAP_ENTRIES, SLOT_COUNT, SLOT_COUNTERS_BYTES, SLOT_TX_OFFSET,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct SlotCounters {
    rx: u64,
    tx: u64,
}

const _: () = assert!(core::mem::size_of::<SlotCounters>() == SLOT_COUNTERS_BYTES);
const _: () = assert!(core::mem::offset_of!(SlotCounters, tx) == SLOT_TX_OFFSET);
const _: () = assert!(ANCESTOR_WALK_LIMIT == 8);
const _: () = assert!(TC_ACT_OK == 0);
const _: () = assert!((BPF_F_RDONLY_PROG as u32) == ABI_RDONLY_PROG);

#[map]
static PRIMARY_IFINDEX: Array<u32> =
    Array::with_max_entries(CONFIG_MAP_ENTRIES, BPF_F_RDONLY_PROG as u32);

#[map]
static CGROUP_SLOTS: HashMap<u64, u32> = HashMap::with_max_entries(CGROUP_MAP_CAP, 0);

#[map]
static COUNTERS: PerCpuArray<SlotCounters> = PerCpuArray::with_max_entries(SLOT_COUNT, 0);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cgroup_skb(ingress)]
pub fn netledger_ingress(ctx: SkBuffContext) -> i32 {
    let skb = ctx.as_ptr().cast::<__sk_buff>();
    let ingress = unsafe { (*skb).ingress_ifindex };
    let want = primary_ifindex();
    if want != 0 && ingress == want {
        if let Some(slot) = slot_for(skb) {
            add(slot, unsafe { (*skb).len }, true);
        }
    }
    CGROUP_SKB_ALLOW
}

#[classifier]
pub fn netledger_egress(ctx: TcContext) -> i32 {
    let skb = ctx.as_ptr().cast::<__sk_buff>();
    if let Some(slot) = slot_for(skb) {
        add(slot, unsafe { (*skb).len }, false);
    }
    TC_ACT_OK as i32
}

fn primary_ifindex() -> u32 {
    match PRIMARY_IFINDEX.get(0) {
        Some(ifindex) => *ifindex,
        None => 0,
    }
}

fn slot_for(skb: *mut __sk_buff) -> Option<u32> {
    let own_id = unsafe { bpf_skb_cgroup_id(skb) };
    if own_id == 0 {
        return None;
    }
    if let Some(slot) = lookup_slot(own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 8, own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 7, own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 6, own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 5, own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 4, own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 3, own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 2, own_id) {
        return Some(slot);
    }
    if let Some(slot) = ancestor_slot(skb, 1, own_id) {
        return Some(slot);
    }
    None
}

#[inline(always)]
fn ancestor_slot(skb: *mut __sk_buff, level: i32, own_id: u64) -> Option<u32> {
    let id = unsafe { bpf_skb_ancestor_cgroup_id(skb, level) };
    if id == 0 || id == own_id {
        return None;
    }
    lookup_slot(id)
}

#[inline(always)]
fn lookup_slot(id: u64) -> Option<u32> {
    if id == 0 {
        return None;
    }
    let slot = match unsafe { CGROUP_SLOTS.get(&id) } {
        Some(slot) => *slot,
        None => return None,
    };
    if slot >= SLOT_COUNT {
        return None;
    }
    Some(slot)
}

#[inline(always)]
fn add(slot: u32, len: u32, rx: bool) {
    if slot >= SLOT_COUNT {
        return;
    }
    let ptr = match COUNTERS.get_ptr_mut(slot) {
        Some(ptr) => ptr,
        None => return,
    };
    unsafe {
        if rx {
            (*ptr).rx = (*ptr).rx.wrapping_add(u64::from(len));
        } else {
            (*ptr).tx = (*ptr).tx.wrapping_add(u64::from(len));
        }
    }
}

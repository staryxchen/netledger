#![no_std]
#![cfg_attr(
    not(test),
    warn(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::unwrap_used,
        clippy::panic,
    )
)]

const SLOT_BOUND: u32 = 32;
/// Slots in the per-CPU counter array. One slot per configured unit.
pub const SLOT_LEN: usize = SLOT_BOUND as usize;
pub const SLOT_COUNT: u32 = SLOT_BOUND;

pub const CGROUP_MAP_CAP: u32 = 256;

const ANCESTOR_BOUND: u32 = 8;
/// Deepest absolute level passed to `bpf_skb_ancestor_cgroup_id`. The walk is this level down to 1.
pub const ANCESTOR_LEVELS: usize = ANCESTOR_BOUND as usize;
pub const ANCESTOR_WALK_LIMIT: u32 = ANCESTOR_BOUND;

/// BPF helper IDs used by userspace test assertions to verify allowed vs. forbidden cgroup helpers.
pub const HELPER_SKB_CGROUP_ID: u32 = 79;
pub const HELPER_GET_CURRENT_CGROUP_ID: u32 = 80;
pub const HELPER_SKB_ANCESTOR_CGROUP_ID: u32 = 83;
pub const HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID: u32 = 123;

/// `cgroup_skb` allow. A zero return would drop the packet.
pub const CGROUP_SKB_ALLOW: i32 = 1;
pub const TC_ACT_OK: i32 = 0;

pub const CONFIG_MAP_ENTRIES: u32 = 1;
/// Program-read-only map flag (`BPF_F_RDONLY_PROG`). Userspace still updates the map.
pub const BPF_F_RDONLY_PROG: u32 = 1 << 7;

/// Per-CPU counter value. `rx` then `tx`, both native-endian `u64`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotCounters {
    pub rx: u64,
    pub tx: u64,
}

pub const SLOT_COUNTERS_BYTES: usize = core::mem::size_of::<SlotCounters>();
pub const SLOT_TX_OFFSET: usize = core::mem::offset_of!(SlotCounters, tx);

const _: () = assert!(SLOT_COUNT == 32);
const _: () = assert!(CGROUP_MAP_CAP == 256);
const _: () = assert!(ANCESTOR_WALK_LIMIT == 8);
const _: () = assert!(HELPER_SKB_CGROUP_ID == 79);
const _: () = assert!(HELPER_GET_CURRENT_CGROUP_ID == 80);
const _: () = assert!(HELPER_SKB_ANCESTOR_CGROUP_ID == 83);
const _: () = assert!(HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID == 123);
const _: () = assert!(CGROUP_SKB_ALLOW == 1);
const _: () = assert!(TC_ACT_OK == 0);
const _: () = assert!(BPF_F_RDONLY_PROG == 128);
const _: () = assert!(SLOT_COUNTERS_BYTES == 16);
const _: () = assert!(SLOT_TX_OFFSET == 8);
const _: () = assert!(core::mem::align_of::<SlotCounters>() == 8);
const _: () = assert!(core::mem::offset_of!(SlotCounters, rx) == 0);

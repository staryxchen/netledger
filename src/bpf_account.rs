use std::collections::BTreeMap;

use netledger_bpf_abi::{
    ANCESTOR_LEVELS, CGROUP_MAP_CAP, CGROUP_SKB_ALLOW, HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID,
    HELPER_GET_CURRENT_CGROUP_ID, HELPER_SKB_ANCESTOR_CGROUP_ID, HELPER_SKB_CGROUP_ID, SLOT_COUNT,
    SLOT_LEN, SlotCounters, TC_ACT_OK,
};

pub const FORBIDDEN_CGROUP_HELPERS: [u32; 2] = [
    HELPER_GET_CURRENT_CGROUP_ID,
    HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID,
];

pub fn cgroup_identity_helper_allowed(helper_id: u32) -> bool {
    helper_id == HELPER_SKB_CGROUP_ID || helper_id == HELPER_SKB_ANCESTOR_CGROUP_ID
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapUpdateError {
    ZeroCgroupId,
    SlotOutOfRange { slot: u32, limit: u32 },
    Full { limit: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopSide {
    Ingress,
    Egress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub len: u32,
    pub ingress_ifindex: u32,
    pub cgroup_id: u64,
    /// Ancestor ids indexed by absolute cgroup level. Level 0 is the root.
    /// Lookup walks `ANCESTOR_LEVELS` down to 1 so a deeper mapped unit wins.
    pub ancestor_at_level: [u64; ANCESTOR_LEVELS + 1],
}

impl Packet {
    pub fn new(len: u32, ingress_ifindex: u32, cgroup_id: u64) -> Self {
        Self {
            len,
            ingress_ifindex,
            cgroup_id,
            ancestor_at_level: [0; ANCESTOR_LEVELS + 1],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCounters {
    pub primary_ifindex: u32,
    slots: BTreeMap<u64, u32>,
    pub per_cpu: Vec<[SlotCounters; SLOT_LEN]>,
}

impl ServiceCounters {
    pub fn new(cpus: usize, primary_ifindex: u32) -> Self {
        Self {
            primary_ifindex,
            slots: BTreeMap::new(),
            per_cpu: vec![[SlotCounters::default(); SLOT_LEN]; cpus],
        }
    }

    pub fn insert_cgroup(&mut self, cgroup_id: u64, slot: u32) -> Result<(), MapUpdateError> {
        if cgroup_id == 0 {
            return Err(MapUpdateError::ZeroCgroupId);
        }
        if u32::try_from(SLOT_LEN).is_ok_and(|limit| slot >= limit) {
            return Err(MapUpdateError::SlotOutOfRange {
                slot,
                limit: SLOT_COUNT,
            });
        }
        if !self.slots.contains_key(&cgroup_id)
            && self.slots.len() >= usize::try_from(CGROUP_MAP_CAP).unwrap_or(usize::MAX)
        {
            return Err(MapUpdateError::Full {
                limit: CGROUP_MAP_CAP,
            });
        }
        self.slots.insert(cgroup_id, slot);
        Ok(())
    }

    pub fn account_ingress(&mut self, cpu: usize, packet: &Packet) -> i32 {
        if self.primary_ifindex != 0 && packet.ingress_ifindex == self.primary_ifindex {
            if let Some(slot) = self.resolve_slot(packet) {
                self.add(cpu, slot, packet.len, true);
            }
        }
        CGROUP_SKB_ALLOW
    }

    pub fn account_egress(&mut self, cpu: usize, packet: &Packet) -> i32 {
        if let Some(slot) = self.resolve_slot(packet) {
            self.add(cpu, slot, packet.len, false);
        }
        TC_ACT_OK
    }

    /// Count one hop the way the attached programs see it.
    ///
    /// Ingress uses `packet.ingress_ifindex`. Egress counts only when `dev_ifindex`
    /// is the primary NIC, because that program is attached to the primary NIC.
    /// A loopback device never reaches it.
    pub fn account_observed(&mut self, dev_ifindex: u32, side: HopSide, packet: &Packet) -> i32 {
        match side {
            HopSide::Ingress => self.account_ingress(0, packet),
            HopSide::Egress => {
                if dev_ifindex != self.primary_ifindex {
                    return TC_ACT_OK;
                }
                self.account_egress(0, packet)
            }
        }
    }

    pub fn clear_slot(&mut self, slot: usize) {
        for cpu in &mut self.per_cpu {
            if let Some(counters) = cpu.get_mut(slot) {
                *counters = SlotCounters::default();
            }
        }
    }

    pub fn sum(&self) -> [SlotCounters; SLOT_LEN] {
        let mut total = [SlotCounters::default(); SLOT_LEN];
        for cpu in &self.per_cpu {
            for (slot, value) in cpu.iter().enumerate() {
                total[slot].rx = total[slot].rx.wrapping_add(value.rx);
                total[slot].tx = total[slot].tx.wrapping_add(value.tx);
            }
        }
        total
    }

    fn resolve_slot(&self, packet: &Packet) -> Option<usize> {
        self.resolve_slot_with(packet, |id| self.slots.get(&id).copied())
    }

    fn resolve_slot_with(
        &self,
        packet: &Packet,
        mut lookup: impl FnMut(u64) -> Option<u32>,
    ) -> Option<usize> {
        let own_id = packet.cgroup_id;
        if own_id == 0 {
            return None;
        }
        if let Some(slot) = lookup(own_id) {
            return slot_index(slot);
        }
        for ancestor in packet.ancestor_at_level[1..=ANCESTOR_LEVELS]
            .iter()
            .rev()
            .copied()
        {
            if ancestor == 0 || ancestor == own_id {
                continue;
            }
            if let Some(slot) = lookup(ancestor) {
                return slot_index(slot);
            }
        }
        None
    }

    fn add(&mut self, cpu: usize, slot: usize, len: u32, rx: bool) {
        let Some(cpu_slots) = self.per_cpu.get_mut(cpu) else {
            return;
        };
        let Some(counters) = cpu_slots.get_mut(slot) else {
            return;
        };
        if rx {
            counters.rx = counters.rx.wrapping_add(u64::from(len));
        } else {
            counters.tx = counters.tx.wrapping_add(u64::from(len));
        }
    }
}

fn slot_index(slot: u32) -> Option<usize> {
    let slot = usize::try_from(slot).ok()?;
    if slot >= SLOT_LEN { None } else { Some(slot) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup::{MAX_DESCENDANT_DEPTH, MAX_UNITS};

    #[test]
    fn identity_helpers_allow_skb_cgroup_and_reject_current_task() {
        assert!(cgroup_identity_helper_allowed(HELPER_SKB_CGROUP_ID));
        assert!(cgroup_identity_helper_allowed(
            HELPER_SKB_ANCESTOR_CGROUP_ID
        ));
        assert!(!cgroup_identity_helper_allowed(
            HELPER_GET_CURRENT_CGROUP_ID
        ));
        assert!(!cgroup_identity_helper_allowed(
            HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID
        ));
        assert!(!cgroup_identity_helper_allowed(1));
        assert_eq!(SLOT_LEN, MAX_UNITS);
        assert_eq!(ANCESTOR_LEVELS, MAX_DESCENDANT_DEPTH);
        assert_eq!(CGROUP_MAP_CAP, 256);
    }

    #[test]
    fn ingress_counts_only_the_primary_ifindex_from_the_config_map() {
        let mut maps = ServiceCounters::new(1, 2);
        maps.insert_cgroup(10, 0).unwrap();

        let on_primary = Packet::new(100, 2, 10);
        assert_eq!(maps.account_ingress(0, &on_primary), CGROUP_SKB_ALLOW);
        assert_eq!(maps.per_cpu[0][0].rx, 100);
        assert_eq!(maps.per_cpu[0][0].tx, 0);

        let on_loopback = Packet::new(50, 1, 10);
        assert_eq!(maps.account_ingress(0, &on_loopback), CGROUP_SKB_ALLOW);
        assert_eq!(maps.per_cpu[0][0].rx, 100);

        let mut unset = ServiceCounters::new(1, 0);
        unset.insert_cgroup(10, 0).unwrap();
        assert_eq!(
            unset.account_ingress(0, &Packet::new(7, 0, 10)),
            CGROUP_SKB_ALLOW
        );
        assert_eq!(unset.per_cpu[0][0].rx, 0);
    }

    #[test]
    fn ingress_uses_direct_cgroup_then_bounded_ancestors() {
        let mut maps = ServiceCounters::new(1, 2);
        maps.insert_cgroup(10, 0).unwrap();
        maps.insert_cgroup(20, 1).unwrap();

        let mut direct = Packet::new(5, 2, 10);
        direct.ancestor_at_level[0] = 20;
        maps.account_ingress(0, &direct);
        assert_eq!(maps.per_cpu[0][0].rx, 5);
        assert_eq!(maps.per_cpu[0][1].rx, 0);

        let mut nested = Packet::new(9, 2, 99);
        nested.ancestor_at_level[7] = 20;
        maps.account_ingress(0, &nested);
        assert_eq!(maps.per_cpu[0][1].rx, 9);

        let unknown = Packet::new(4, 2, 99);
        maps.account_ingress(0, &unknown);
        assert_eq!(maps.sum()[0].rx, 5);
        assert_eq!(maps.sum()[1].rx, 9);
    }

    #[test]
    fn ancestor_walk_charges_the_deeper_mapped_unit() {
        let mut maps = ServiceCounters::new(1, 2);
        maps.insert_cgroup(200, 0).unwrap();
        maps.insert_cgroup(300, 1).unwrap();

        let mut child = Packet::new(11, 2, 999);
        child.ancestor_at_level[2] = 200;
        child.ancestor_at_level[3] = 300;
        assert_eq!(maps.account_ingress(0, &child), CGROUP_SKB_ALLOW);
        assert_eq!(maps.per_cpu[0][1].rx, 11);
        assert_eq!(maps.per_cpu[0][0].rx, 0);
    }

    #[test]
    fn egress_counts_without_reading_ifindex_and_returns_tc_act_ok() {
        let mut maps = ServiceCounters::new(1, 2);
        maps.insert_cgroup(10, 3).unwrap();
        let loopback = Packet::new(40, 1, 10);
        assert_eq!(maps.account_egress(0, &loopback), TC_ACT_OK);
        assert_eq!(maps.per_cpu[0][3].tx, 40);
        assert_eq!(maps.per_cpu[0][3].rx, 0);

        let missing = Packet::new(8, 2, 77);
        assert_eq!(maps.account_egress(0, &missing), TC_ACT_OK);
        assert_eq!(maps.per_cpu[0][3].tx, 40);
    }

    #[test]
    fn ifindex_twin_counts_primary_nic_once_and_skips_loopback() {
        let mut maps = ServiceCounters::new(2, 2);
        maps.insert_cgroup(10, 0).unwrap();
        maps.insert_cgroup(20, 1).unwrap();
        maps.insert_cgroup(30, 2).unwrap();

        let hops = [
            (2, HopSide::Ingress, 100, 2, 10u64),
            (1, HopSide::Ingress, 40, 1, 30),
            (2, HopSide::Egress, 70, 2, 20),
            (1, HopSide::Egress, 40, 1, 30),
            (2, HopSide::Ingress, 5, 2, 10),
        ];
        for (dev, side, len, ingress, cgroup) in hops {
            let packet = Packet::new(len, ingress, cgroup);
            let rc = maps.account_observed(dev, side, &packet);
            let allow = match side {
                HopSide::Ingress => CGROUP_SKB_ALLOW,
                HopSide::Egress => TC_ACT_OK,
            };
            assert_eq!(rc, allow);
        }

        let total = maps.sum();
        assert_eq!(total[0].rx, 105);
        assert_eq!(total[0].tx, 0);
        assert_eq!(total[1].rx, 0);
        assert_eq!(total[1].tx, 70);
        assert_eq!(total[2], SlotCounters::default());
    }

    #[test]
    fn userspace_sums_per_cpu_values_with_wrapping() {
        let mut maps = ServiceCounters::new(2, 2);
        maps.insert_cgroup(10, 0).unwrap();
        maps.account_ingress(0, &Packet::new(10, 2, 10));
        maps.account_egress(1, &Packet::new(25, 1, 10));
        assert_eq!(maps.sum()[0].rx, 10);
        assert_eq!(maps.sum()[0].tx, 25);
        maps.per_cpu[0][0].rx = u64::MAX;
        maps.account_ingress(0, &Packet::new(1, 2, 10));
        assert_eq!(maps.per_cpu[0][0].rx, 0);
        assert_eq!(maps.sum()[0].tx, 25);
    }

    #[test]
    fn hash_map_rejects_zero_ids_out_of_range_slots_and_the_257th_entry() {
        let mut maps = ServiceCounters::new(1, 2);
        assert_eq!(maps.insert_cgroup(0, 0), Err(MapUpdateError::ZeroCgroupId));
        assert_eq!(
            maps.insert_cgroup(1, 32),
            Err(MapUpdateError::SlotOutOfRange {
                slot: 32,
                limit: 32
            })
        );
        for id in 1..=256 {
            maps.insert_cgroup(id, 0).unwrap();
        }
        maps.insert_cgroup(1, 4).unwrap();
        assert_eq!(
            maps.insert_cgroup(257, 0),
            Err(MapUpdateError::Full { limit: 256 })
        );
        maps.account_ingress(9, &Packet::new(3, 2, 1));
        assert_eq!(maps.per_cpu[0][4].rx, 0);
    }

    #[test]
    fn clear_slot_zeroes_an_in_range_slot_and_ignores_out_of_range() {
        let mut maps = ServiceCounters::new(2, 2);
        maps.insert_cgroup(10, 0).unwrap();
        maps.insert_cgroup(11, 1).unwrap();
        maps.account_ingress(0, &Packet::new(5, 2, 10));
        maps.account_egress(1, &Packet::new(7, 2, 11));
        assert_eq!(maps.per_cpu[0][0].rx, 5);
        assert_eq!(maps.per_cpu[1][1].tx, 7);

        maps.clear_slot(0);
        assert_eq!(maps.per_cpu[0][0], SlotCounters::default());
        assert_eq!(maps.per_cpu[1][0], SlotCounters::default());
        assert_eq!(maps.per_cpu[1][1].tx, 7);

        maps.clear_slot(SLOT_LEN);
        maps.clear_slot(usize::MAX);
        assert_eq!(maps.per_cpu[1][1].tx, 7);
    }

    #[test]
    fn socketless_packet_short_circuits_before_ancestor_walk() {
        let mut maps = ServiceCounters::new(1, 2);
        maps.insert_cgroup(200, 0).unwrap();

        let mut socketless = Packet::new(128, 2, 0);
        socketless.ancestor_at_level[1] = 100;
        socketless.ancestor_at_level[2] = 200;

        let mut probed = Vec::new();
        let slot = maps.resolve_slot_with(&socketless, |id| {
            probed.push(id);
            maps.slots.get(&id).copied()
        });
        assert_eq!(slot, None);
        assert_eq!(probed, Vec::<u64>::new());

        assert_eq!(maps.account_ingress(0, &socketless), CGROUP_SKB_ALLOW);
        assert_eq!(maps.account_egress(0, &socketless), TC_ACT_OK);
        assert_eq!(maps.sum()[0], SlotCounters::default());
    }

    #[test]
    fn untracked_packet_skips_own_id_and_zero_ancestors() {
        let mut maps = ServiceCounters::new(1, 2);
        maps.insert_cgroup(999, 0).unwrap();

        // Realistic cgroup v2 hierarchy at depth 4: distinct ancestors at 1..=3,
        // own_id at depth 4, and 0 for all levels above depth (5..=8).
        let mut untracked = Packet::new(64, 2, 42);
        untracked.ancestor_at_level[1] = 10;
        untracked.ancestor_at_level[2] = 20;
        untracked.ancestor_at_level[3] = 30;
        untracked.ancestor_at_level[4] = 42;

        let mut probed = Vec::new();
        let slot = maps.resolve_slot_with(&untracked, |id| {
            probed.push(id);
            maps.slots.get(&id).copied()
        });
        assert_eq!(slot, None);
        assert_eq!(probed, vec![42, 30, 20, 10]);

        assert_eq!(maps.account_ingress(0, &untracked), CGROUP_SKB_ALLOW);
        assert_eq!(maps.account_egress(0, &untracked), TC_ACT_OK);
        assert_eq!(maps.sum()[0], SlotCounters::default());
    }

    #[test]
    fn deduplicated_walk_preserves_deeper_mapped_unit_precedence() {
        let mut maps = ServiceCounters::new(1, 2);
        maps.insert_cgroup(100, 0).unwrap();
        maps.insert_cgroup(200, 1).unwrap();

        // Realistic cgroup v2 hierarchy at depth 4: mapped ancestors at levels 1 and 2,
        // unmapped child at level 3, own_id at depth 4, and 0 at levels 5..=8.
        let mut packet = Packet::new(33, 2, 500);
        packet.ancestor_at_level[1] = 100;
        packet.ancestor_at_level[2] = 200;
        packet.ancestor_at_level[3] = 300;
        packet.ancestor_at_level[4] = 500;

        let mut probed = Vec::new();
        let slot = maps.resolve_slot_with(&packet, |id| {
            probed.push(id);
            maps.slots.get(&id).copied()
        });
        assert_eq!(slot, Some(1));
        assert_eq!(probed, vec![500, 300, 200]);

        assert_eq!(maps.account_ingress(0, &packet), CGROUP_SKB_ALLOW);
        assert_eq!(maps.per_cpu[0][1].rx, 33);
        assert_eq!(maps.per_cpu[0][0].rx, 0);
    }
}

//! User-space cgroup v2 identity for systemd unit attribution.
//!
//! Cgroup ids are parsed from `name_to_handle_at` file-handle bytes. This module never calls
//! `open_by_handle_at` (that needs `CAP_DAC_READ_SEARCH`; the id is already in the handle) and
//! never calls `systemctl`. The ledger key stays the configured `*.service` or `*.socket`
//! string, one directory each. `generation_id` is that directory's id, not a descendant id.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use crate::source::{EntityKey, RawCounterSample, TrafficBytes};

/// `FILEID_KERNFS` from `include/linux/exportfs.h`. kernfs encodes the cgroup id as a native-endian
/// `u64` with this handle type.
pub const FILEID_KERNFS: i32 = 0xfe;

/// Payload length of a cgroup file handle (`kernfs_encode_fh` writes two `u32`s).
pub const CGROUP_HANDLE_BYTES: u32 = 8;

pub const CGROUP_MOUNT: &str = "/sys/fs/cgroup";

/// Configured systemd units, and BPF slot table size.
pub const MAX_UNITS: usize = 32;

/// Descendant walk limit below a unit directory. The unit directory itself is depth 0.
pub const MAX_DESCENDANT_DEPTH: usize = 8;

/// Ids kept per unit, including the unit directory. Further ids are truncated.
pub const MAX_IDS_PER_UNIT: usize = 64;

/// Fallback search depth measured in path components below the cgroup root.
pub const MAX_RESOLVE_DEPTH: usize = 8;

/// Directories one walk may visit or hold in its queue.
///
/// Both the fallback search and the descendant roll-up keep `visited + queued` within this bound.
pub const MAX_RESOLVE_NODES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupError {
    InvalidHandle(String),
    InvalidPath(String),
    InvalidUnit(String),
    DuplicateUnit(String),
    TooManyUnits {
        found: usize,
        limit: usize,
    },
    #[cfg(test)]
    SearchLimit {
        limit: usize,
    },
    InvalidSlot(String),
    Reconcile(String),
}

impl fmt::Display for CgroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandle(msg) => write!(f, "invalid cgroup file handle: {msg}"),
            Self::InvalidPath(msg) => write!(f, "invalid cgroup path: {msg}"),
            Self::InvalidUnit(unit) => write!(f, "invalid systemd unit '{unit}'"),
            Self::DuplicateUnit(unit) => write!(f, "duplicate systemd unit '{unit}'"),
            Self::TooManyUnits { found, limit } => {
                write!(
                    f,
                    "at most {limit} systemd units are supported, found {found}"
                )
            }
            #[cfg(test)]
            Self::SearchLimit { limit } => {
                write!(f, "cgroup search exceeded {limit} directories")
            }
            Self::InvalidSlot(msg) => write!(f, "invalid cgroup slot: {msg}"),
            Self::Reconcile(msg) => write!(f, "unattributed reconciliation failed: {msg}"),
        }
    }
}

impl std::error::Error for CgroupError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedCgroupPath {
    /// Path relative to [`CGROUP_MOUNT`], without a leading slash.
    pub rel: String,
    pub class: CgroupPathClass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupPathClass {
    /// Exactly `system.slice/<unit>` for a `*.service` or `*.socket` unit.
    SystemUnit {
        unit: String,
    },
    /// A descendant of that unit directory (scope, delegated child, nested unit).
    SystemUnitDescendant {
        unit: String,
    },
    /// Any path under `user.slice`. This is not a separate ledger key.
    UserSlice,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUnit {
    /// Ledger key: the configured `*.service` or `*.socket` string, never a `user@` rewrite.
    pub unit: String,
    pub rel_path: String,
    pub cgroup_id: u64,
    /// Path components below the cgroup root.
    pub depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRollup {
    pub slot: u16,
    pub unit: String,
    /// Cgroup id of the unit directory. `None` when the unit is not in the tree.
    /// Child ids do not change this value.
    pub generation_id: Option<u64>,
    pub rel_path: Option<String>,
    /// Ids owned by this slot after the deeper-unit conflict rule. The unit directory id is first.
    pub cgroup_ids: Vec<u64>,
}

/// Record of ids that did not fit in a unit's slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Truncation {
    /// How many ids were not kept (a lower bound when directory enumeration hits the walk budget).
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupRollup {
    pub units: Vec<UnitRollup>,
    /// Units that dropped ids past [`MAX_IDS_PER_UNIT`] or the walk budget.
    pub truncated: BTreeMap<String, Truncation>,
    /// Units whose fallback search hit [`MAX_RESOLVE_NODES`] and were left unresolved.
    pub search_limited: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedTraffic {
    pub rx_bytes: i128,
    pub tx_bytes: i128,
}

/// Cumulative counters for one unit slot.
///
/// On an id change, `observed` still carries the pre-reset map cumulative (the old life) together
/// with the new directory id. [`flush_then_reset`] submits that cumulative under the old id, then
/// stores the new id with a zeroed slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSlot {
    pub unit: String,
    pub generation_id: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushReset {
    /// Samples to submit in one `sample_once` before adopting [`Self::slots`].
    pub samples: Vec<RawCounterSample>,
    /// Slot table after the flush. A changed unit is zeroed under the new id.
    pub slots: Vec<UnitSlot>,
}

/// Bounded list of direct child directory names under a cgroup directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChildNames {
    pub names: Vec<String>,
    /// True when the directory had more child directories than the enumeration cap.
    pub truncated: bool,
}

pub trait CgroupTree {
    fn cgroup_id(&self, rel_path: &str) -> Option<u64>;
    fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames;
}

/// In-memory cgroup tree. Inserts store an explicit id; parent directories are implied by prefixes
/// so tests can describe leaves without inventing ids for every ancestor.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct MemoryCgroupTree {
    nodes: BTreeMap<String, u64>,
}

#[cfg(test)]
impl MemoryCgroupTree {
    pub fn insert(&mut self, path: &str, cgroup_id: u64) -> Result<(), CgroupError> {
        if cgroup_id == 0 {
            return Err(CgroupError::InvalidHandle(
                "cgroup id must be non-zero".to_string(),
            ));
        }
        let norm = normalize_cgroup_path(path)?;
        if self.nodes.contains_key(&norm.rel) {
            return Err(CgroupError::InvalidPath(format!(
                "duplicate cgroup path '{}'",
                norm.rel
            )));
        }
        self.nodes.insert(norm.rel, cgroup_id);
        Ok(())
    }
}

#[cfg(test)]
impl CgroupTree for MemoryCgroupTree {
    fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
        self.nodes.get(rel_path).copied()
    }

    fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames {
        let mut names = BTreeSet::new();
        let mut truncated = false;
        for key in self.nodes.keys() {
            let Some(rest) = suffix_after(key, rel_path) else {
                continue;
            };
            let Some(name) = rest.split('/').next() else {
                continue;
            };
            if name.is_empty() || names.contains(name) {
                continue;
            }
            if names.len() >= limit {
                truncated = true;
                break;
            }
            names.insert(name.to_string());
        }
        ChildNames {
            names: names.into_iter().collect(),
            truncated,
        }
    }
}

#[cfg(test)]
fn suffix_after<'a>(key: &'a str, parent: &str) -> Option<&'a str> {
    if parent.is_empty() {
        return Some(key);
    }
    key.strip_prefix(parent)?.strip_prefix('/')
}

pub fn check_unit_limit(count: usize) -> Result<(), CgroupError> {
    if count > MAX_UNITS {
        Err(CgroupError::TooManyUnits {
            found: count,
            limit: MAX_UNITS,
        })
    } else {
        Ok(())
    }
}

/// Suffixes accepted in `services.units`. Each name is one cgroup directory.
const TRACKED_UNIT_SUFFIXES: [&str; 2] = [".service", ".socket"];

/// `services.units` entry: `*.service` or `*.socket` with a non-empty stem.
///
/// Rejects an empty stem (`.service`, `.socket`), `/`, `..`, a non-graphic byte, and any other
/// suffix. Config validation calls this function.
pub fn validate_unit_name(unit: &str) -> Result<(), CgroupError> {
    if tracked_unit_suffix(unit).is_none()
        || unit.contains('/')
        || unit.contains("..")
        || !unit.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(CgroupError::InvalidUnit(unit.to_string()));
    }
    Ok(())
}

fn tracked_unit_suffix(name: &str) -> Option<&'static str> {
    TRACKED_UNIT_SUFFIXES
        .into_iter()
        .find(|suffix| name.ends_with(suffix) && name.len() > suffix.len())
}

/// Parse a cgroup id from the bytes `name_to_handle_at` writes into `struct file_handle`.
///
/// Layout (native endian, little-endian on the supported targets): `handle_bytes` (`u32`),
/// `handle_type` (`i32`, must be [`FILEID_KERNFS`]), then the 8-byte kernfs id. Extra trailing
/// buffer bytes are ignored. A zero id is rejected.
pub fn parse_cgroup_id_handle(bytes: &[u8]) -> Result<u64, CgroupError> {
    if bytes.len() < 8 {
        return Err(CgroupError::InvalidHandle(
            "file handle header is truncated".to_string(),
        ));
    }
    let handle_bytes = read_u32(&bytes[0..4]);
    let handle_type = read_i32(&bytes[4..8]);
    if handle_type != FILEID_KERNFS {
        return Err(CgroupError::InvalidHandle(format!(
            "handle type {handle_type} is not FILEID_KERNFS ({FILEID_KERNFS})"
        )));
    }
    if handle_bytes != CGROUP_HANDLE_BYTES {
        return Err(CgroupError::InvalidHandle(format!(
            "handle_bytes {handle_bytes} is not {CGROUP_HANDLE_BYTES}"
        )));
    }
    if bytes.len() < 16 {
        return Err(CgroupError::InvalidHandle(
            "cgroup id payload is truncated".to_string(),
        ));
    }
    let mut id_bytes = [0u8; 8];
    id_bytes.copy_from_slice(&bytes[8..16]);
    let id = u64::from_ne_bytes(id_bytes);
    if id == 0 {
        return Err(CgroupError::InvalidHandle(
            "cgroup id must be non-zero".to_string(),
        ));
    }
    Ok(id)
}

fn read_u32(bytes: &[u8]) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(bytes);
    u32::from_ne_bytes(buf)
}

fn read_i32(bytes: &[u8]) -> i32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(bytes);
    i32::from_ne_bytes(buf)
}

/// Normalize a cgroup path. Absolute paths must sit under [`CGROUP_MOUNT`]. Any `..` component is
/// rejected rather than resolved. `.` and repeated slashes collapse.
pub fn normalize_cgroup_path(path: &str) -> Result<NormalizedCgroupPath, CgroupError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(CgroupError::InvalidPath(
            "cgroup path must not be empty".to_string(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(CgroupError::InvalidPath(
            "cgroup path contains NUL".to_string(),
        ));
    }

    let relative = if let Some(rest) = trimmed.strip_prefix(CGROUP_MOUNT) {
        if rest.is_empty() {
            return Err(CgroupError::InvalidPath(
                "cgroup root is not a unit path".to_string(),
            ));
        }
        if !rest.starts_with('/') {
            return Err(CgroupError::InvalidPath(format!(
                "'{trimmed}' is outside {CGROUP_MOUNT}"
            )));
        }
        rest
    } else if trimmed.starts_with('/') {
        return Err(CgroupError::InvalidPath(format!(
            "'{trimmed}' is outside {CGROUP_MOUNT}"
        )));
    } else {
        trimmed
    };

    let mut components = Vec::new();
    for component in relative.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return Err(CgroupError::InvalidPath(format!(
                "'{trimmed}' contains '..'"
            )));
        }
        components.push(component.to_string());
    }
    if components.is_empty() {
        return Err(CgroupError::InvalidPath(
            "cgroup path has no components".to_string(),
        ));
    }

    let class = classify_components(&components);
    Ok(NormalizedCgroupPath {
        rel: components.join("/"),
        class,
    })
}

fn classify_components(components: &[String]) -> CgroupPathClass {
    if components.first().map(String::as_str) == Some("user.slice") {
        return CgroupPathClass::UserSlice;
    }
    if components.len() >= 2 && components[0] == "system.slice" && is_unit_component(&components[1])
    {
        let unit = components[1].clone();
        if components.len() == 2 {
            return CgroupPathClass::SystemUnit { unit };
        }
        return CgroupPathClass::SystemUnitDescendant { unit };
    }
    CgroupPathClass::Other
}

fn is_unit_component(name: &str) -> bool {
    tracked_unit_suffix(name).is_some() && !name.contains("..")
}

pub fn system_unit_rel_path(unit: &str) -> Result<String, CgroupError> {
    validate_unit_name(unit)?;
    Ok(format!("system.slice/{unit}"))
}

/// Resolve `unit` at `system.slice/<unit>` when that directory has an id. Otherwise search the
/// tree by directory name, bounded by [`MAX_RESOLVE_DEPTH`] and [`MAX_RESOLVE_NODES`], skipping
/// `user.slice` at depth 1 so unprivileged user cgroups cannot match system units or consume the
/// node budget.
///
/// The shallowest match wins; equal depth breaks ties by path string. After a match at depth
/// `d`, the search finishes that depth and does not enqueue depth `d + 1`. Child enumeration
/// stops once `visited + queued` would pass the node budget, so a wide deeper level cannot
/// discard a shallower match.
#[cfg(test)]
pub fn resolve_system_unit(
    tree: &dyn CgroupTree,
    unit: &str,
) -> Result<Option<ResolvedUnit>, CgroupError> {
    let mut resolution = resolve_units(tree, &[unit])?;
    if !resolution.search_limited.is_empty() {
        return Err(CgroupError::SearchLimit {
            limit: MAX_RESOLVE_NODES,
        });
    }
    Ok(resolution.resolved.pop().flatten())
}

fn prefer_resolved(candidate: ResolvedUnit, best: Option<ResolvedUnit>) -> ResolvedUnit {
    match best {
        None => candidate,
        Some(current)
            if candidate.depth < current.depth
                || (candidate.depth == current.depth && candidate.rel_path < current.rel_path) =>
        {
            candidate
        }
        Some(current) => current,
    }
}

fn path_depth(rel: &str) -> u32 {
    if rel.is_empty() {
        0
    } else {
        u32::try_from(rel.split('/').count()).unwrap_or(u32::MAX)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ResolveOptions<'a> {
    pub(crate) path_hints: &'a BTreeMap<String, String>,
    pub(crate) allow_fallback_bfs: bool,
}

/// Assign one slot per configured unit and roll descendant cgroup ids into that slot.
///
/// The walk keeps at most [`MAX_IDS_PER_UNIT`] ids and does not descend more than
/// [`MAX_DESCENDANT_DEPTH`] levels below the unit directory. Configured units nested under this
/// one are skipped before that cap, so an inner unit does not crowd out the outer unit's own
/// children. When two configured units both see an id, the unit whose directory is deeper owns it.
///
/// Queued and visited nodes stay within [`MAX_RESOLVE_NODES`]. Ids past the cap are counted.
#[cfg(test)]
pub(crate) fn rollup_units(
    tree: &dyn CgroupTree,
    units: &[&str],
) -> Result<CgroupRollup, CgroupError> {
    let empty_hints = BTreeMap::new();
    rollup_units_with_options(
        tree,
        units,
        ResolveOptions {
            path_hints: &empty_hints,
            allow_fallback_bfs: true,
        },
    )
}

pub(crate) fn rollup_units_with_options(
    tree: &dyn CgroupTree,
    units: &[&str],
    options: ResolveOptions<'_>,
) -> Result<CgroupRollup, CgroupError> {
    check_unit_limit(units.len())?;
    let mut seen = BTreeSet::new();
    for unit in units {
        validate_unit_name(unit)?;
        if !seen.insert(*unit) {
            return Err(CgroupError::DuplicateUnit((*unit).to_string()));
        }
    }

    struct Candidate {
        slot: u16,
        unit: String,
        generation_id: Option<u64>,
        rel_path: Option<String>,
        depth: u32,
        ids: Vec<u64>,
        truncated: Truncation,
    }

    let resolution = resolve_units_with_options(tree, units, options)?;
    let search_limited = resolution.search_limited;
    let resolved: Vec<(u16, String, Option<ResolvedUnit>)> = units
        .iter()
        .zip(resolution.resolved)
        .enumerate()
        .map(|(index, (unit, found))| {
            let slot = u16::try_from(index).expect("unit index fits in u16 after the 32-unit cap");
            (slot, (*unit).to_string(), found)
        })
        .collect();

    let mut candidates = Vec::with_capacity(resolved.len());
    for (slot, unit, found) in &resolved {
        let Some(found) = found else {
            candidates.push(Candidate {
                slot: *slot,
                unit: unit.clone(),
                generation_id: None,
                rel_path: None,
                depth: 0,
                ids: Vec::new(),
                truncated: Truncation { dropped: 0 },
            });
            continue;
        };
        let skip_roots: Vec<&str> = resolved
            .iter()
            .filter_map(|(_, _, other)| {
                let path = other.as_ref()?.rel_path.as_str();
                if path_is_under(path, &found.rel_path) {
                    Some(path)
                } else {
                    None
                }
            })
            .collect();
        let walk = collect_subtree(tree, &found.rel_path, found.cgroup_id, &skip_roots);
        candidates.push(Candidate {
            slot: *slot,
            unit: unit.clone(),
            generation_id: Some(found.cgroup_id),
            rel_path: Some(found.rel_path.clone()),
            depth: found.depth,
            ids: walk.ids,
            truncated: walk.truncated,
        });
    }

    let mut winner: BTreeMap<u64, (u32, u16)> = BTreeMap::new();
    for candidate in &candidates {
        for id in &candidate.ids {
            match winner.get(id) {
                Some((depth, slot))
                    if candidate.depth < *depth
                        || (candidate.depth == *depth && candidate.slot >= *slot) => {}
                _ => {
                    winner.insert(*id, (candidate.depth, candidate.slot));
                }
            }
        }
    }

    let mut truncated = BTreeMap::new();
    let mut rolled = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if candidate.truncated.dropped > 0 {
            truncated.insert(candidate.unit.clone(), candidate.truncated);
        }
        let cgroup_ids = candidate
            .ids
            .into_iter()
            .filter(|id| {
                winner
                    .get(id)
                    .is_some_and(|(_, slot)| *slot == candidate.slot)
            })
            .collect::<Vec<_>>();
        rolled.push(UnitRollup {
            slot: candidate.slot,
            unit: candidate.unit,
            generation_id: candidate.generation_id,
            rel_path: candidate.rel_path,
            cgroup_ids,
        });
    }

    Ok(CgroupRollup {
        units: rolled,
        truncated,
        search_limited,
    })
}

pub(crate) struct UnitResolution {
    pub(crate) resolved: Vec<Option<ResolvedUnit>>,
    pub(crate) search_limited: Vec<String>,
}

fn validated_path_hint(unit: &str, hint: &str) -> Option<(String, u32)> {
    let normalized = normalize_cgroup_path(hint).ok()?;
    if normalized.class == CgroupPathClass::UserSlice {
        return None;
    }
    if normalized.rel.rsplit('/').next() != Some(unit) {
        return None;
    }
    let depth = path_depth(&normalized.rel);
    if usize::try_from(depth).unwrap_or(usize::MAX) > MAX_RESOLVE_DEPTH {
        return None;
    }
    Some((normalized.rel, depth))
}

pub(crate) fn resolve_units(
    tree: &dyn CgroupTree,
    units: &[&str],
) -> Result<UnitResolution, CgroupError> {
    let empty_hints = BTreeMap::new();
    resolve_units_with_options(
        tree,
        units,
        ResolveOptions {
            path_hints: &empty_hints,
            allow_fallback_bfs: true,
        },
    )
}

pub(crate) fn resolve_units_with_options(
    tree: &dyn CgroupTree,
    units: &[&str],
    options: ResolveOptions<'_>,
) -> Result<UnitResolution, CgroupError> {
    let mut resolved: Vec<Option<ResolvedUnit>> = vec![None; units.len()];
    let mut pending_indices = Vec::new();
    let mut pending_by_name: BTreeMap<&str, usize> = BTreeMap::new();

    for (index, &unit) in units.iter().enumerate() {
        let preferred = system_unit_rel_path(unit)?;
        if let Some(cgroup_id) = tree.cgroup_id(&preferred) {
            resolved[index] = Some(ResolvedUnit {
                unit: unit.to_string(),
                depth: path_depth(&preferred),
                rel_path: preferred,
                cgroup_id,
            });
            continue;
        }
        if let Some(hint) = options.path_hints.get(unit) {
            if let Some((hint_rel, depth)) = validated_path_hint(unit, hint) {
                if hint_rel != preferred {
                    if let Some(cgroup_id) = tree.cgroup_id(&hint_rel) {
                        resolved[index] = Some(ResolvedUnit {
                            unit: unit.to_string(),
                            depth,
                            rel_path: hint_rel,
                            cgroup_id,
                        });
                        continue;
                    }
                }
            }
        }
        pending_indices.push(index);
        pending_by_name.insert(unit, index);
    }

    if pending_indices.is_empty() || !options.allow_fallback_bfs {
        return Ok(UnitResolution {
            resolved,
            search_limited: Vec::new(),
        });
    }

    let pending_count = pending_indices.len();
    let mut matched_count = 0usize;
    let mut max_matched_depth = 0usize;
    let mut queue = VecDeque::from([(String::new(), 0usize)]);
    let mut visited = 0usize;
    // Shallowest depth at which child enumeration stopped early because of the node budget.
    let mut truncated_at: Option<usize> = None;

    while let Some((dir, depth)) = queue.pop_front() {
        if matched_count == pending_count && depth > max_matched_depth {
            break;
        }
        visited += 1;
        if depth > 0 && depth <= MAX_RESOLVE_DEPTH {
            if let Some(leaf) = dir.rsplit('/').next() {
                if let Some(&unit_idx) = pending_by_name.get(leaf) {
                    let already_shallower = resolved[unit_idx].as_ref().is_some_and(|found| {
                        usize::try_from(found.depth).unwrap_or(usize::MAX) < depth
                    });
                    if !already_shallower {
                        if let Some(cgroup_id) = tree.cgroup_id(&dir) {
                            let candidate = ResolvedUnit {
                                unit: units[unit_idx].to_string(),
                                rel_path: dir.clone(),
                                cgroup_id,
                                depth: path_depth(&dir),
                            };
                            if resolved[unit_idx].is_none() {
                                matched_count += 1;
                                max_matched_depth = max_matched_depth.max(depth);
                            }
                            resolved[unit_idx] =
                                Some(prefer_resolved(candidate, resolved[unit_idx].take()));
                        }
                    }
                }
            }
        }
        if depth >= MAX_RESOLVE_DEPTH {
            continue;
        }
        if matched_count == pending_count && depth >= max_matched_depth {
            continue;
        }
        let remaining = MAX_RESOLVE_NODES.saturating_sub(visited + queue.len());
        if remaining == 0 && truncated_at.is_some_and(|trunc_depth| trunc_depth <= depth + 1) {
            continue;
        }
        let children = tree.child_names(&dir, remaining);
        for name in children.names {
            if name == "." || name == ".." || name.contains('/') {
                continue;
            }
            if depth == 0 && name == "user.slice" {
                continue;
            }
            if visited + queue.len() >= MAX_RESOLVE_NODES {
                truncated_at = Some(truncated_at.map_or(depth + 1, |prev| prev.min(depth + 1)));
                break;
            }
            let child = if dir.is_empty() {
                name
            } else {
                format!("{dir}/{name}")
            };
            queue.push_back((child, depth + 1));
        }
        if children.truncated {
            truncated_at = Some(truncated_at.map_or(depth + 1, |prev| prev.min(depth + 1)));
        }
    }

    let mut search_limited = Vec::new();
    if let Some(trunc_depth) = truncated_at {
        for &unit_idx in &pending_indices {
            let shallower_than_truncation = resolved[unit_idx].as_ref().is_some_and(|found| {
                usize::try_from(found.depth).unwrap_or(usize::MAX) < trunc_depth
            });
            if !shallower_than_truncation {
                resolved[unit_idx] = None;
                search_limited.push(units[unit_idx].to_string());
            }
        }
    }

    Ok(UnitResolution {
        resolved,
        search_limited,
    })
}

struct SubtreeWalk {
    ids: Vec<u64>,
    truncated: Truncation,
}

fn collect_subtree(
    tree: &dyn CgroupTree,
    unit_path: &str,
    root_cgroup_id: u64,
    skip_roots: &[&str],
) -> SubtreeWalk {
    let mut kept = Vec::new();
    let mut kept_ids = BTreeSet::new();
    let mut dropped = 0u64;
    let mut extra_dropped = 0u64;
    let mut queue = VecDeque::from([(unit_path.to_string(), 0usize)]);
    let mut visited = 0usize;

    while let Some((path, depth)) = queue.pop_front() {
        visited += 1;
        let cgroup_id = if depth == 0 {
            Some(root_cgroup_id)
        } else {
            tree.cgroup_id(&path)
        };
        if let Some(id) = cgroup_id {
            if !kept_ids.contains(&id) {
                if kept.len() < MAX_IDS_PER_UNIT {
                    kept.push(id);
                    kept_ids.insert(id);
                } else {
                    dropped = dropped.saturating_add(1);
                }
            }
        }
        if depth == MAX_DESCENDANT_DEPTH || kept.len() >= MAX_IDS_PER_UNIT {
            continue;
        }
        let remaining = MAX_RESOLVE_NODES.saturating_sub(visited + queue.len());
        let child_limit = remaining.saturating_add(skip_roots.len());
        let children = tree.child_names(&path, child_limit);
        for (idx, name) in children.names.iter().enumerate() {
            if name == "." || name == ".." || name.contains('/') {
                continue;
            }
            let child = join_child(&path, name);
            if path_is_skipped(&child, skip_roots) {
                continue;
            }
            if visited + queue.len() >= MAX_RESOLVE_NODES {
                account_unqueued(
                    &children.names[idx..],
                    &path,
                    skip_roots,
                    &mut extra_dropped,
                );
                break;
            }
            queue.push_back((child, depth + 1));
        }
        if children.truncated {
            extra_dropped = extra_dropped.saturating_add(1);
        }
    }

    dropped = dropped.saturating_add(extra_dropped);
    SubtreeWalk {
        ids: kept,
        truncated: Truncation { dropped },
    }
}

fn account_unqueued(names: &[String], parent: &str, skip_roots: &[&str], extra_dropped: &mut u64) {
    for name in names {
        if name == "." || name == ".." || name.contains('/') {
            continue;
        }
        let child = join_child(parent, name);
        if path_is_skipped(&child, skip_roots) {
            continue;
        }
        *extra_dropped = extra_dropped.saturating_add(1);
    }
}

fn join_child(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn path_is_under(path: &str, root: &str) -> bool {
    path.len() > root.len()
        && path.starts_with(root)
        && path.as_bytes().get(root.len()) == Some(&b'/')
}

fn path_is_skipped(path: &str, skip_roots: &[&str]) -> bool {
    skip_roots
        .iter()
        .any(|root| path == *root || path_is_under(path, root))
}

/// Plan the sample that books an old unit life, then zero the slot under a new cgroup id.
///
/// `observed` is the full set of units visible on this scan. For an id change, `observed` carries
/// the new directory id and the map cumulative from before the slot is zeroed. The submitted
/// sample uses the old id with that cumulative. The returned slot stores the new id and zeros.
/// The new life's cumulative is submitted on a later call, never in this one.
///
/// Units present only in `previous` are submitted once (their last cumulative) and dropped.
pub fn flush_then_reset(
    previous: &[UnitSlot],
    observed: &[UnitSlot],
) -> Result<FlushReset, CgroupError> {
    check_slots(previous)?;
    check_slots(observed)?;

    let mut prev_by_unit: BTreeMap<&str, &UnitSlot> = BTreeMap::new();
    for slot in previous {
        prev_by_unit.insert(slot.unit.as_str(), slot);
    }

    let mut seen = BTreeSet::new();
    let mut samples = Vec::new();
    let mut slots = Vec::new();
    for obs in observed {
        let _ = seen.insert(obs.unit.as_str());
        match prev_by_unit.get(obs.unit.as_str()) {
            None => {
                samples.push(sample_from_slot(obs));
                slots.push(obs.clone());
            }
            Some(prev) if prev.generation_id == obs.generation_id => {
                samples.push(sample_from_slot(obs));
                slots.push(obs.clone());
            }
            Some(prev) => {
                samples.push(RawCounterSample {
                    entity: EntityKey::Service(obs.unit.clone()),
                    rx_bytes: obs.rx_bytes,
                    tx_bytes: obs.tx_bytes,
                    rx_packets: 0,
                    tx_packets: 0,
                    generation_id: prev.generation_id,
                });
                slots.push(UnitSlot {
                    unit: obs.unit.clone(),
                    generation_id: obs.generation_id,
                    rx_bytes: 0,
                    tx_bytes: 0,
                });
            }
        }
    }
    for prev in previous {
        if !seen.contains(prev.unit.as_str()) {
            samples.push(sample_from_slot(prev));
        }
    }
    Ok(FlushReset { samples, slots })
}

fn check_slots(slots: &[UnitSlot]) -> Result<(), CgroupError> {
    check_unit_limit(slots.len())?;
    let mut seen = BTreeSet::new();
    for slot in slots {
        validate_unit_name(&slot.unit)?;
        if slot.generation_id == 0 {
            return Err(CgroupError::InvalidSlot(format!(
                "unit '{}' has cgroup id 0",
                slot.unit
            )));
        }
        if !seen.insert(slot.unit.as_str()) {
            return Err(CgroupError::InvalidSlot(format!(
                "duplicate unit '{}'",
                slot.unit
            )));
        }
    }
    Ok(())
}

fn sample_from_slot(slot: &UnitSlot) -> RawCounterSample {
    RawCounterSample {
        entity: EntityKey::Service(slot.unit.clone()),
        rx_bytes: slot.rx_bytes,
        tx_bytes: slot.tx_bytes,
        rx_packets: 0,
        tx_packets: 0,
        generation_id: slot.generation_id,
    }
}

/// `unattributed = primary - Σ units`, per direction. The difference keeps its sign.
/// This is query-time arithmetic: callers must not write the result into a services map or day bucket.
pub fn unattributed(
    primary: TrafficBytes,
    units: &[TrafficBytes],
) -> Result<SignedTraffic, CgroupError> {
    let mut rx_sum: i128 = 0;
    let mut tx_sum: i128 = 0;
    for unit in units {
        rx_sum = rx_sum
            .checked_add(i128::from(unit.rx_bytes))
            .ok_or_else(|| CgroupError::Reconcile("rx sum does not fit in i128".to_string()))?;
        tx_sum = tx_sum
            .checked_add(i128::from(unit.tx_bytes))
            .ok_or_else(|| CgroupError::Reconcile("tx sum does not fit in i128".to_string()))?;
    }
    let rx_bytes = i128::from(primary.rx_bytes)
        .checked_sub(rx_sum)
        .ok_or_else(|| CgroupError::Reconcile("rx difference does not fit in i128".to_string()))?;
    let tx_bytes = i128::from(primary.tx_bytes)
        .checked_sub(tx_sum)
        .ok_or_else(|| CgroupError::Reconcile("tx difference does not fit in i128".to_string()))?;
    Ok(SignedTraffic { rx_bytes, tx_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{DayBucket, LEDGER_SCHEMA_VERSION, LedgerStore};
    use crate::test_support::temp_dir;
    use jiff::civil::Date;
    use std::fs;

    fn handle_bytes(id: u64) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&CGROUP_HANDLE_BYTES.to_ne_bytes());
        bytes[4..8].copy_from_slice(&FILEID_KERNFS.to_ne_bytes());
        bytes[8..16].copy_from_slice(&id.to_ne_bytes());
        bytes
    }

    fn tree(nodes: &[(&str, u64)]) -> MemoryCgroupTree {
        let mut tree = MemoryCgroupTree::default();
        for (path, id) in nodes {
            tree.insert(path, *id).unwrap();
        }
        tree
    }

    fn id_to_slot(rollup: &CgroupRollup) -> BTreeMap<u64, u16> {
        let mut map = BTreeMap::new();
        for unit in &rollup.units {
            for &id in &unit.cgroup_ids {
                let prev = map.insert(id, unit.slot);
                assert!(
                    prev.is_none(),
                    "duplicate cgroup id {id} across slots {prev:?} and {}",
                    unit.slot
                );
            }
        }
        map
    }

    /// Panics if a walk asks for children at or under `deny`.
    struct GuardedTree<'a> {
        inner: &'a MemoryCgroupTree,
        deny: &'a str,
    }

    impl CgroupTree for GuardedTree<'_> {
        fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
            self.inner.cgroup_id(rel_path)
        }

        fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames {
            let denied = rel_path == self.deny
                || (rel_path.starts_with(self.deny)
                    && rel_path.as_bytes().get(self.deny.len()) == Some(&b'/'));
            assert!(!denied, "walk entered {rel_path}");
            self.inner.child_names(rel_path, limit)
        }
    }

    #[test]
    fn parses_kernfs_file_handle_and_rejects_malformed_bytes() {
        let id = 0x1122_3344_5566_7788;
        assert_eq!(parse_cgroup_id_handle(&handle_bytes(id)).unwrap(), id);

        // Supported targets are little-endian. This locks the kernel's native layout.
        const _: () = {
            assert!(
                cfg!(target_endian = "little"),
                "netledger targets are little-endian"
            );
        };
        let raw: &[u8] = &[
            8, 0, 0, 0, 0xfe, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        ];
        assert_eq!(parse_cgroup_id_handle(raw).unwrap(), id);

        let mut extra = handle_bytes(id).to_vec();
        extra.push(0xff);
        assert_eq!(parse_cgroup_id_handle(&extra).unwrap(), id);

        assert!(parse_cgroup_id_handle(&[0, 0, 0, 8]).is_err());
        assert!(parse_cgroup_id_handle(&handle_bytes(id)[..12]).is_err());

        let mut wrong_type = handle_bytes(id);
        wrong_type[4..8].copy_from_slice(&1i32.to_ne_bytes());
        assert!(
            parse_cgroup_id_handle(&wrong_type)
                .unwrap_err()
                .to_string()
                .contains("FILEID_KERNFS")
        );

        let mut wrong_len = handle_bytes(id);
        wrong_len[0..4].copy_from_slice(&4u32.to_ne_bytes());
        assert!(parse_cgroup_id_handle(&wrong_len).is_err());

        assert!(parse_cgroup_id_handle(&handle_bytes(0)).is_err());
    }

    #[test]
    fn normalizes_system_unit_scope_user_slice_and_rejects_dotdot() {
        let unit =
            normalize_cgroup_path("/sys/fs/cgroup/system.slice/./edge-proxy.service/").unwrap();
        assert_eq!(unit.rel, "system.slice/edge-proxy.service");
        assert_eq!(
            unit.class,
            CgroupPathClass::SystemUnit {
                unit: "edge-proxy.service".to_string()
            }
        );

        let scope = normalize_cgroup_path("system.slice/app.service/run-42.scope").unwrap();
        assert_eq!(scope.rel, "system.slice/app.service/run-42.scope");
        assert_eq!(
            scope.class,
            CgroupPathClass::SystemUnitDescendant {
                unit: "app.service".to_string()
            }
        );

        let user = normalize_cgroup_path(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app.service",
        )
        .unwrap();
        assert_eq!(user.class, CgroupPathClass::UserSlice);
        assert_eq!(
            user.rel,
            "user.slice/user-1000.slice/user@1000.service/app.slice/app.service"
        );
        assert!(!user.rel.contains("user@1000:"));

        let dotdot = normalize_cgroup_path("system.slice/../../etc/passwd").unwrap_err();
        assert!(dotdot.to_string().contains(".."));
        assert!(
            normalize_cgroup_path("foo/../bar")
                .unwrap_err()
                .to_string()
                .contains("..")
        );
        assert!(normalize_cgroup_path("/etc/passwd").is_err());
        let mut rejected = MemoryCgroupTree::default();
        assert!(rejected.insert("system.slice/../../etc/passwd", 1).is_err());
    }

    #[test]
    fn resolves_system_slice_before_bounded_fallback() {
        let both = tree(&[
            ("app.service", 1),
            ("system.slice/app.service", 2),
            (
                "user.slice/user-1000.slice/user@1000.service/app.slice/app.service",
                9,
            ),
        ]);
        let resolved = resolve_system_unit(&both, "app.service").unwrap().unwrap();
        assert_eq!(resolved.cgroup_id, 2);
        assert_eq!(resolved.rel_path, "system.slice/app.service");
        assert_eq!(resolved.unit, "app.service");

        let fallback = tree(&[("custom.slice/edge-proxy.service", 42)]);
        let found = resolve_system_unit(&fallback, "edge-proxy.service")
            .unwrap()
            .unwrap();
        assert_eq!(found.cgroup_id, 42);
        assert_eq!(found.unit, "edge-proxy.service");
        assert_eq!(found.rel_path, "custom.slice/edge-proxy.service");

        let ties = tree(&[
            ("b/app.service", 2),
            ("a/app.service", 1),
            ("a/b/c/d/app.service", 3),
        ]);
        let shallow = resolve_system_unit(&ties, "app.service").unwrap().unwrap();
        assert_eq!(shallow.rel_path, "a/app.service");
        assert_eq!(shallow.cgroup_id, 1);

        let depth8 = "d1/d2/d3/d4/d5/d6/d7/app.service";
        let deep_ok = tree(&[(depth8, 8)]);
        assert_eq!(
            resolve_system_unit(&deep_ok, "app.service")
                .unwrap()
                .unwrap()
                .cgroup_id,
            8
        );
        let depth9 = "d1/d2/d3/d4/d5/d6/d7/d8/app.service";
        let too_deep = tree(&[(depth9, 9)]);
        assert!(
            resolve_system_unit(&too_deep, "app.service")
                .unwrap()
                .is_none()
        );

        assert!(
            resolve_system_unit(&MemoryCgroupTree::default(), "app.service")
                .unwrap()
                .is_none()
        );
        assert!(resolve_system_unit(&both, "not-a-unit").is_err());
    }

    #[test]
    fn fallback_resolution_excludes_user_slice_from_matching_and_node_budget() {
        let mut spoof_tree = MemoryCgroupTree::default();
        spoof_tree
            .insert(
                "user.slice/user-1000.slice/user@1000.service/app.slice/edge-proxy.service",
                4242,
            )
            .unwrap();
        spoof_tree
            .insert(
                "user.slice/user-1000.slice/user@1000.service/app.slice/edge-proxy.service/child",
                4243,
            )
            .unwrap();
        assert!(
            resolve_system_unit(&spoof_tree, "edge-proxy.service")
                .unwrap()
                .is_none()
        );
        let rollup = rollup_units(&spoof_tree, &["edge-proxy.service"]).unwrap();
        assert_eq!(rollup.units.len(), 1);
        assert_eq!(rollup.units[0].unit, "edge-proxy.service");
        assert_eq!(rollup.units[0].rel_path, None);
        assert_eq!(rollup.units[0].generation_id, None);
        assert!(rollup.units[0].cgroup_ids.is_empty());
        assert!(id_to_slot(&rollup).is_empty());

        struct AssertNoUserSliceVisit<'a> {
            inner: &'a MemoryCgroupTree,
        }
        impl CgroupTree for AssertNoUserSliceVisit<'_> {
            fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
                assert!(
                    rel_path != "user.slice" && !rel_path.starts_with("user.slice/"),
                    "unexpected cgroup_id lookup under user.slice: {rel_path}"
                );
                self.inner.cgroup_id(rel_path)
            }

            fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames {
                assert!(
                    rel_path != "user.slice" && !rel_path.starts_with("user.slice/"),
                    "unexpected child_names traversal under user.slice: {rel_path}"
                );
                self.inner.child_names(rel_path, limit)
            }
        }

        let mut flood_tree = MemoryCgroupTree::default();
        for i in 0..1024u64 {
            flood_tree
                .insert(
                    &format!("user.slice/user-1000.slice/user@1000.service/app.slice/d{i:04}"),
                    10_000 + i,
                )
                .unwrap();
        }
        flood_tree
            .insert(
                "zz-custom.slice/tier1/tier2/tier3/tier4/edge-proxy.service",
                9001,
            )
            .unwrap();
        let guarded = AssertNoUserSliceVisit { inner: &flood_tree };
        let resolved = resolve_system_unit(&guarded, "edge-proxy.service")
            .unwrap()
            .unwrap();
        assert_eq!(resolved.cgroup_id, 9001);
        assert_eq!(
            resolved.rel_path,
            "zz-custom.slice/tier1/tier2/tier3/tier4/edge-proxy.service"
        );
    }

    #[test]
    fn fallback_search_stops_at_the_node_budget() {
        let mut crowded = MemoryCgroupTree::default();
        for i in 0..2_000 {
            crowded
                .insert(&format!("n{i:04}"), u64::try_from(i).unwrap() + 1)
                .unwrap();
        }
        let err = resolve_system_unit(&crowded, "missing.service").unwrap_err();
        match err {
            CgroupError::SearchLimit { limit } => assert_eq!(limit, MAX_RESOLVE_NODES),
            other => panic!("expected search limit, got {other:?}"),
        }

        crowded.insert("system.slice/live.service", 9_001).unwrap();
        let rollup = rollup_units(&crowded, &["missing.service", "live.service"]).unwrap();
        assert_eq!(rollup.units[0].unit, "missing.service");
        assert_eq!(rollup.units[0].generation_id, None);
        assert!(rollup.units[0].cgroup_ids.is_empty());
        assert_eq!(rollup.units[1].unit, "live.service");
        assert_eq!(rollup.units[1].generation_id, Some(9_001));
        assert_eq!(rollup.units[1].cgroup_ids, vec![9_001]);
        assert_eq!(id_to_slot(&rollup).get(&9_001), Some(&1));
        assert_eq!(rollup.search_limited, vec!["missing.service".to_string()]);
    }

    #[test]
    fn rolls_descendants_into_one_slot_deeper_unit_wins_and_cap_truncates() {
        let nested = tree(&[
            ("system.slice/outer.service", 10),
            ("system.slice/outer.service/worker.scope", 11),
            ("system.slice/outer.service/inner.service", 20),
            ("system.slice/outer.service/inner.service/inner.scope", 21),
        ]);
        let rollup = rollup_units(&nested, &["outer.service", "inner.service"]).unwrap();
        assert_eq!(rollup.units[0].generation_id, Some(10));
        assert_eq!(rollup.units[1].generation_id, Some(20));
        assert_eq!(rollup.units[0].cgroup_ids, vec![10, 11]);
        assert_eq!(rollup.units[1].cgroup_ids, vec![20, 21]);
        let slots = id_to_slot(&rollup);
        assert_eq!(slots.len(), 4);
        assert_eq!(slots[&10], 0);
        assert_eq!(slots[&11], 0);
        assert_eq!(slots[&20], 1);
        assert_eq!(slots[&21], 1);

        let first = rollup_units(
            &tree(&[
                ("system.slice/app.service", 10),
                ("system.slice/app.service/worker.scope", 11),
            ]),
            &["app.service"],
        )
        .unwrap();
        let second = rollup_units(
            &tree(&[
                ("system.slice/app.service", 10),
                ("system.slice/app.service/worker.scope", 99),
            ]),
            &["app.service"],
        )
        .unwrap();
        assert_eq!(first.units[0].generation_id, Some(10));
        assert_eq!(second.units[0].generation_id, Some(10));
        assert_eq!(second.units[0].cgroup_ids, vec![10, 99]);
        let planned = flush_then_reset(
            &[UnitSlot {
                unit: "app.service".to_string(),
                generation_id: 10,
                rx_bytes: 10,
                tx_bytes: 20,
            }],
            &[UnitSlot {
                unit: "app.service".to_string(),
                generation_id: second.units[0].generation_id.unwrap(),
                rx_bytes: 15,
                tx_bytes: 25,
            }],
        )
        .unwrap();
        assert_eq!(planned.slots[0].rx_bytes, 15);
        assert_eq!(planned.slots[0].generation_id, 10);
        assert_eq!(planned.samples[0].generation_id, 10);

        let mut chain = "system.slice/app.service".to_string();
        let mut nodes = vec![(chain.clone(), 1u64)];
        for depth in 1..=9 {
            chain = format!("{chain}/d{depth}");
            nodes.push((chain.clone(), u64::try_from(depth).unwrap() + 1));
        }
        let refs: Vec<(&str, u64)> = nodes.iter().map(|(p, id)| (p.as_str(), *id)).collect();
        let deep = tree(&refs);
        let rolled = rollup_units(&deep, &["app.service"]).unwrap();
        let deep_slots = id_to_slot(&rolled);
        assert!(deep_slots.contains_key(&1));
        assert!(deep_slots.contains_key(&9));
        assert!(!deep_slots.contains_key(&10));

        let mut wide = MemoryCgroupTree::default();
        wide.insert("system.slice/app.service", 1000).unwrap();
        for i in 0..70 {
            wide.insert(
                &format!("system.slice/app.service/c{i:02}"),
                1001 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }
        let capped = rollup_units(&wide, &["app.service"]).unwrap();
        assert_eq!(capped.units[0].cgroup_ids.len(), MAX_IDS_PER_UNIT);
        assert_eq!(capped.units[0].cgroup_ids[0], 1000);
        assert_eq!(*capped.units[0].cgroup_ids.last().unwrap(), 1063);
        assert_eq!(capped.truncated["app.service"], Truncation { dropped: 7 });
        let capped_slots = id_to_slot(&capped);
        for id in 1064..=1070 {
            assert!(!capped_slots.contains_key(&id));
        }

        let missing = rollup_units(&MemoryCgroupTree::default(), &["app.service"]).unwrap();
        assert_eq!(missing.units[0].slot, 0);
        assert_eq!(missing.units[0].generation_id, None);
        assert!(id_to_slot(&missing).is_empty());

        let names: Vec<String> = (0..32).map(|i| format!("u{i}.service")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let full = rollup_units(&MemoryCgroupTree::default(), &refs).unwrap();
        assert_eq!(full.units.len(), 32);
        assert_eq!(full.units[31].slot, 31);

        let too_many: Vec<String> = (0..33).map(|i| format!("u{i}.service")).collect();
        let too_many_refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
        assert_eq!(
            rollup_units(&MemoryCgroupTree::default(), &too_many_refs).unwrap_err(),
            CgroupError::TooManyUnits {
                found: 33,
                limit: 32
            }
        );
        assert!(matches!(
            rollup_units(&nested, &["outer.service", "outer.service"]).unwrap_err(),
            CgroupError::DuplicateUnit(_)
        ));
    }

    #[test]
    fn fallback_keeps_shallow_match_when_deeper_level_is_wide() {
        let mut wide = MemoryCgroupTree::default();
        wide.insert("custom.slice/app.service", 7).unwrap();
        for i in 0..2_000 {
            wide.insert(
                &format!("wide/branch/n{i:04}/d1/d2/d3/leaf"),
                10_000 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }
        let guarded = GuardedTree {
            inner: &wide,
            deny: "wide/branch",
        };
        let found = resolve_system_unit(&guarded, "app.service")
            .unwrap()
            .unwrap();
        assert_eq!(found.cgroup_id, 7);
        assert_eq!(found.rel_path, "custom.slice/app.service");
        assert_eq!(found.depth, 2);
    }

    #[test]
    fn nested_unit_is_excluded_before_the_id_cap() {
        let mut nested = MemoryCgroupTree::default();
        nested.insert("system.slice/outer.service", 1).unwrap();
        nested
            .insert("system.slice/outer.service/inner.service", 2)
            .unwrap();
        nested
            .insert("system.slice/outer.service/inner.service/inner.scope", 3)
            .unwrap();
        for i in 0..63 {
            nested
                .insert(
                    &format!("system.slice/outer.service/z{i:02}"),
                    100 + u64::try_from(i).unwrap(),
                )
                .unwrap();
        }
        let rollup = rollup_units(&nested, &["outer.service", "inner.service"]).unwrap();
        let outer = &rollup.units[0];
        let inner = &rollup.units[1];
        assert!(!rollup.truncated.contains_key("outer.service"));
        assert_eq!(outer.cgroup_ids.len(), MAX_IDS_PER_UNIT);
        assert_eq!(outer.cgroup_ids[0], 1);
        assert_eq!(*outer.cgroup_ids.last().unwrap(), 162);
        assert!(!outer.cgroup_ids.contains(&2));
        assert!(!outer.cgroup_ids.contains(&3));
        assert_eq!(inner.generation_id, Some(2));
        assert_eq!(inner.cgroup_ids, vec![2, 3]);
        let slots = id_to_slot(&rollup);
        assert_eq!(slots[&2], 1);
        assert_eq!(slots[&3], 1);
        assert_eq!(slots[&162], 0);
    }

    #[test]
    fn descendant_walk_caps_truncation_and_does_not_enter_overflow() {
        let mut wide = MemoryCgroupTree::default();
        wide.insert("system.slice/app.service", 1000).unwrap();
        for i in 0..80 {
            wide.insert(
                &format!("system.slice/app.service/c{i:02}"),
                1001 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }
        wide.insert("system.slice/app.service/c63/hidden/leaf", 9_999)
            .unwrap();
        let guarded = GuardedTree {
            inner: &wide,
            deny: "system.slice/app.service/c63",
        };
        let rolled = rollup_units(&guarded, &["app.service"]).unwrap();
        let truncation = &rolled.truncated["app.service"];
        assert_eq!(truncation.dropped, 17);
        assert_eq!(rolled.units[0].cgroup_ids.len(), MAX_IDS_PER_UNIT);
        let slots = id_to_slot(&rolled);
        assert!(!slots.contains_key(&1064));
        assert!(!slots.contains_key(&9_999));
    }

    struct CountingTree<'a> {
        inner: &'a dyn CgroupTree,
        cgroup_id_calls: std::sync::atomic::AtomicUsize,
        child_names_calls: std::sync::atomic::AtomicUsize,
        max_child_names_returned: std::sync::atomic::AtomicUsize,
        cgroup_id_by_path: std::cell::RefCell<BTreeMap<String, usize>>,
    }

    impl<'a> CountingTree<'a> {
        fn new(inner: &'a dyn CgroupTree) -> Self {
            Self {
                inner,
                cgroup_id_calls: std::sync::atomic::AtomicUsize::new(0),
                child_names_calls: std::sync::atomic::AtomicUsize::new(0),
                max_child_names_returned: std::sync::atomic::AtomicUsize::new(0),
                cgroup_id_by_path: std::cell::RefCell::new(BTreeMap::new()),
            }
        }

        fn reset(&self) {
            use std::sync::atomic::Ordering;

            self.cgroup_id_calls.store(0, Ordering::Relaxed);
            self.child_names_calls.store(0, Ordering::Relaxed);
            self.max_child_names_returned.store(0, Ordering::Relaxed);
            self.cgroup_id_by_path.borrow_mut().clear();
        }

        fn cgroup_id_calls(&self) -> usize {
            self.cgroup_id_calls
                .load(std::sync::atomic::Ordering::Relaxed)
        }

        fn child_names_calls(&self) -> usize {
            self.child_names_calls
                .load(std::sync::atomic::Ordering::Relaxed)
        }

        fn cgroup_id_calls_for(&self, rel_path: &str) -> usize {
            self.cgroup_id_by_path
                .borrow()
                .get(rel_path)
                .copied()
                .unwrap_or(0)
        }
    }

    impl CgroupTree for CountingTree<'_> {
        fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
            self.cgroup_id_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            *self
                .cgroup_id_by_path
                .borrow_mut()
                .entry(rel_path.to_string())
                .or_insert(0) += 1;
            self.inner.cgroup_id(rel_path)
        }

        fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames {
            self.child_names_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let res = self.inner.child_names(rel_path, limit);
            self.max_child_names_returned
                .fetch_max(res.names.len(), std::sync::atomic::Ordering::Relaxed);
            res
        }
    }

    #[test]
    fn rollup_bounds_cgroup_id_calls_and_child_enumeration_on_wide_unit() {
        use std::sync::atomic::Ordering;

        let mut tree = MemoryCgroupTree::default();
        tree.insert("system.slice/app.service", 10_000).unwrap();
        for i in 0..5_000 {
            tree.insert(
                &format!("system.slice/app.service/c{i:04}"),
                20_000 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }
        let counting = CountingTree::new(&tree);
        let rollup = rollup_units(&counting, &["app.service"]).unwrap();

        assert!(
            counting.cgroup_id_calls.load(Ordering::Relaxed) <= MAX_RESOLVE_NODES + 2,
            "cgroup_id calls exceeded bound: {}",
            counting.cgroup_id_calls.load(Ordering::Relaxed)
        );
        assert!(
            counting.max_child_names_returned.load(Ordering::Relaxed) <= MAX_RESOLVE_NODES,
            "child_names returned too many entries: {}",
            counting.max_child_names_returned.load(Ordering::Relaxed)
        );
        assert_eq!(rollup.units[0].cgroup_ids.len(), MAX_IDS_PER_UNIT);
        let truncation = &rollup.truncated["app.service"];
        assert!(truncation.dropped >= u64::try_from(MAX_RESOLVE_NODES - MAX_IDS_PER_UNIT).unwrap());
    }

    #[test]
    fn resolve_propagates_truncated_child_names_as_search_limit() {
        struct TruncatedDirTree {
            inner: MemoryCgroupTree,
            truncate_dir: &'static str,
        }

        impl CgroupTree for TruncatedDirTree {
            fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
                self.inner.cgroup_id(rel_path)
            }

            fn child_names(&self, rel_path: &str, limit: usize) -> ChildNames {
                let mut children = self.inner.child_names(rel_path, limit);
                if rel_path == self.truncate_dir {
                    children.truncated = true;
                }
                children
            }
        }

        // Truncation at depth 0 (children at depth 1) causes SearchLimit even when a match exists at depth 1.
        let at_depth1 = TruncatedDirTree {
            inner: tree(&[("app.service", 42)]),
            truncate_dir: "",
        };
        assert!(matches!(
            resolve_system_unit(&at_depth1, "app.service").unwrap_err(),
            CgroupError::SearchLimit {
                limit: MAX_RESOLVE_NODES,
            }
        ));

        // A match at depth 1 is still returned when truncation occurs at depth 2.
        let deeper_trunc = TruncatedDirTree {
            inner: tree(&[("app.service", 42), ("other/leaf", 99)]),
            truncate_dir: "other",
        };
        let found = resolve_system_unit(&deeper_trunc, "app.service")
            .unwrap()
            .unwrap();
        assert_eq!(found.cgroup_id, 42);
        assert_eq!(found.rel_path, "app.service");
    }

    #[test]
    fn deferred_unqueued_sampling_bounds_lookups_when_queued_dirs_have_no_ids() {
        use std::sync::atomic::Ordering;

        let mut tree = MemoryCgroupTree::default();
        tree.insert("system.slice/app.service", 10_000).unwrap();
        // 1023 intermediate directories with no cgroup_id of their own fill the queue.
        for i in 0..(MAX_RESOLVE_NODES - 1) {
            tree.insert(
                &format!("system.slice/app.service/a{i:04}/leaf"),
                30_000 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }
        // Remaining direct siblings do not fit in the queue, so they go through account_unqueued.
        for i in 0..2_000 {
            tree.insert(
                &format!("system.slice/app.service/z{i:04}"),
                50_000 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }
        let counting = CountingTree::new(&tree);
        let rollup = rollup_units(&counting, &["app.service"]).unwrap();

        assert!(
            counting.cgroup_id_calls.load(Ordering::Relaxed) <= MAX_RESOLVE_NODES + 2,
            "cgroup_id calls exceeded bound: {}",
            counting.cgroup_id_calls.load(Ordering::Relaxed)
        );
        let truncation = &rollup.truncated["app.service"];
        assert!(truncation.dropped > 0);
    }

    #[test]
    fn wide_unit_excludes_nested_configured_unit_while_bounded() {
        use std::sync::atomic::Ordering;

        let mut tree = MemoryCgroupTree::default();
        tree.insert("system.slice/outer.service", 1).unwrap();
        tree.insert("system.slice/outer.service/inner.service", 2)
            .unwrap();
        tree.insert("system.slice/outer.service/pool", 3).unwrap();
        for i in 0..2_000 {
            tree.insert(
                &format!("system.slice/outer.service/pool/c{i:04}"),
                100 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }
        let counting = CountingTree::new(&tree);
        let rollup = rollup_units(&counting, &["outer.service", "inner.service"]).unwrap();

        assert!(
            counting.cgroup_id_calls.load(Ordering::Relaxed) <= MAX_RESOLVE_NODES + 5,
            "cgroup_id calls exceeded bound: {}",
            counting.cgroup_id_calls.load(Ordering::Relaxed)
        );
        assert!(!rollup.units[0].cgroup_ids.contains(&2));
        assert_eq!(rollup.units[1].cgroup_ids, vec![2]);
        assert_eq!(id_to_slot(&rollup)[&2], 1);
        assert!(rollup.truncated["outer.service"].dropped > 0);
    }

    #[test]
    fn flush_then_reset_submits_old_id_and_zeroes_the_new_slot() {
        let previous = [UnitSlot {
            unit: "app.service".to_string(),
            generation_id: 10,
            rx_bytes: 400,
            tx_bytes: 700,
        }];
        let observed = [UnitSlot {
            unit: "app.service".to_string(),
            generation_id: 11,
            rx_bytes: 450,
            tx_bytes: 800,
        }];
        let planned = flush_then_reset(&previous, &observed).unwrap();
        assert_eq!(planned.samples.len(), 1);
        assert_eq!(
            planned.samples[0].entity,
            EntityKey::Service("app.service".to_string())
        );
        assert_eq!(planned.samples[0].generation_id, 10);
        assert_eq!(planned.samples[0].rx_bytes, 450);
        assert_eq!(planned.samples[0].tx_bytes, 800);
        assert_eq!(planned.slots[0].generation_id, 11);
        assert_eq!(planned.slots[0].rx_bytes, 0);
        assert_eq!(planned.slots[0].tx_bytes, 0);

        let steady = flush_then_reset(
            &planned.slots,
            &[UnitSlot {
                unit: "app.service".to_string(),
                generation_id: 11,
                rx_bytes: 30,
                tx_bytes: 40,
            }],
        )
        .unwrap();
        assert_eq!(steady.samples[0].generation_id, 11);
        assert_eq!(steady.samples[0].rx_bytes, 30);
        assert_eq!(steady.samples[0].tx_bytes, 40);
        assert_eq!(steady.slots[0].rx_bytes, 30);
        assert_ne!(steady.samples[0].generation_id, 10);

        let gone = flush_then_reset(&previous, &[]).unwrap();
        assert!(gone.slots.is_empty());
        assert_eq!(gone.samples[0].generation_id, 10);
        assert_eq!(gone.samples[0].rx_bytes, 400);

        let zero = UnitSlot {
            unit: "app.service".to_string(),
            generation_id: 0,
            rx_bytes: 1,
            tx_bytes: 2,
        };
        let err = flush_then_reset(&[zero], &[]).unwrap_err();
        assert!(err.to_string().contains("cgroup id 0"), "{err}");

        let duplicate = [
            UnitSlot {
                unit: "app.service".to_string(),
                generation_id: 1,
                rx_bytes: 1,
                tx_bytes: 1,
            },
            UnitSlot {
                unit: "app.service".to_string(),
                generation_id: 2,
                rx_bytes: 3,
                tx_bytes: 4,
            },
        ];
        let err = flush_then_reset(&[], &duplicate).unwrap_err();
        assert!(
            err.to_string().contains("duplicate unit 'app.service'"),
            "{err}"
        );
    }

    #[test]
    fn validate_unit_name_accepts_service_and_socket() {
        for unit in [
            "ssh.socket",
            "ssh.service",
            "a.socket",
            "edge-proxy.service",
            "ssh@.socket",
            "user@1000.service",
            "foo.socket.service",
        ] {
            assert!(validate_unit_name(unit).is_ok(), "{unit}");
        }
    }

    #[test]
    fn validate_unit_name_rejects_empty_stem_unknown_suffix_and_separators() {
        for unit in [
            "",
            ".socket",
            ".service",
            "ssh",
            "socket",
            "ssh.sock",
            "ssh.SOCKET",
            "ssh.scope",
            "ssh.slice",
            "ssh.mount",
            "ssh.target",
            "ssh.timer",
            "ssh.path",
            "system.slice/ssh.socket",
            "ssh/socket.service",
            "..socket",
            "foo..socket",
            "ssh..service",
            "ssh.socket/extra",
            "ssh.socket ",
            "ssh .socket",
            "ssh.socket\n",
            "ssh中.socket",
        ] {
            let err = validate_unit_name(unit).unwrap_err();
            assert!(
                err.to_string().contains("invalid systemd unit"),
                "{unit}: {err}"
            );
        }
        assert_eq!(
            rollup_units(&MemoryCgroupTree::default(), &["ssh.socket", "ssh.socket"]).unwrap_err(),
            CgroupError::DuplicateUnit("ssh.socket".to_string())
        );
    }

    #[test]
    fn classifies_socket_directories_beside_service_directories() {
        let socket = normalize_cgroup_path("/sys/fs/cgroup/system.slice/./ssh.socket/").unwrap();
        assert_eq!(socket.rel, "system.slice/ssh.socket");
        assert_eq!(
            socket.class,
            CgroupPathClass::SystemUnit {
                unit: "ssh.socket".to_string()
            }
        );

        let child = normalize_cgroup_path("system.slice/ssh.socket/child.scope").unwrap();
        assert_eq!(
            child.class,
            CgroupPathClass::SystemUnitDescendant {
                unit: "ssh.socket".to_string()
            }
        );

        let service = normalize_cgroup_path("system.slice/haproxy.service").unwrap();
        assert_eq!(
            service.class,
            CgroupPathClass::SystemUnit {
                unit: "haproxy.service".to_string()
            }
        );
        assert_eq!(
            normalize_cgroup_path("system.slice/foo.scope")
                .unwrap()
                .class,
            CgroupPathClass::Other
        );
        assert_eq!(
            normalize_cgroup_path("system.slice/foo..socket")
                .unwrap()
                .class,
            CgroupPathClass::Other
        );
    }

    #[test]
    fn rollup_keeps_sibling_socket_and_service_as_separate_rows() {
        let both = tree(&[
            ("system.slice/ssh.service", 10),
            ("system.slice/ssh.service/worker.scope", 11),
            ("system.slice/ssh.socket", 20),
            ("system.slice/ssh.socket/child", 21),
            ("system.slice/haproxy.service", 30),
            ("custom.slice/ssh.socket", 99),
        ]);
        let rollup =
            rollup_units(&both, &["ssh.service", "ssh.socket", "haproxy.service"]).unwrap();
        assert_eq!(rollup.units[0].unit, "ssh.service");
        assert_eq!(rollup.units[0].generation_id, Some(10));
        assert_eq!(
            rollup.units[0].rel_path.as_deref(),
            Some("system.slice/ssh.service")
        );
        assert_eq!(rollup.units[0].cgroup_ids, vec![10, 11]);
        assert_eq!(rollup.units[1].unit, "ssh.socket");
        assert_eq!(rollup.units[1].generation_id, Some(20));
        assert_eq!(
            rollup.units[1].rel_path.as_deref(),
            Some("system.slice/ssh.socket")
        );
        assert_eq!(rollup.units[1].cgroup_ids, vec![20, 21]);
        assert_eq!(rollup.units[2].cgroup_ids, vec![30]);
        let slots = id_to_slot(&rollup);
        assert_eq!(slots[&20], 1);
        assert_eq!(slots[&10], 0);
        assert!(!slots.contains_key(&99));

        let service_only = rollup_units(&both, &["ssh.service"]).unwrap();
        assert_eq!(service_only.units[0].cgroup_ids, vec![10, 11]);
        assert!(!id_to_slot(&service_only).contains_key(&20));
        let socket_only = rollup_units(&both, &["ssh.socket"]).unwrap();
        assert_eq!(socket_only.units[0].cgroup_ids, vec![20, 21]);
        assert!(!id_to_slot(&socket_only).contains_key(&10));

        let nested = tree(&[
            ("system.slice/app.service", 1),
            ("system.slice/app.service/helper.socket", 2),
            ("system.slice/app.service/helper.socket/inner", 3),
        ]);
        let owned = rollup_units(&nested, &["app.service", "helper.socket"]).unwrap();
        assert_eq!(owned.units[0].cgroup_ids, vec![1]);
        assert_eq!(owned.units[1].generation_id, Some(2));
        assert_eq!(
            owned.units[1].rel_path.as_deref(),
            Some("system.slice/app.service/helper.socket")
        );
        assert_eq!(owned.units[1].cgroup_ids, vec![2, 3]);
        let parent_only = rollup_units(&nested, &["app.service"]).unwrap();
        assert_eq!(parent_only.units[0].cgroup_ids, vec![1, 2, 3]);
    }

    #[test]
    fn socket_unit_recreation_and_disappearance_follow_generation_id() {
        let live = tree(&[
            ("system.slice/ssh.socket", 30),
            ("system.slice/ssh.service", 40),
        ]);
        let rollup = rollup_units(&live, &["ssh.socket", "ssh.service"]).unwrap();
        assert_eq!(rollup.units[0].generation_id, Some(30));
        assert_eq!(rollup.units[1].generation_id, Some(40));

        let service_only = tree(&[("system.slice/ssh.service", 40)]);
        let gone = rollup_units(&service_only, &["ssh.socket", "ssh.service"]).unwrap();
        assert_eq!(gone.units[0].unit, "ssh.socket");
        assert_eq!(gone.units[0].generation_id, None);
        assert!(gone.units[0].cgroup_ids.is_empty());
        assert_eq!(gone.units[0].rel_path, None);
        assert_eq!(gone.units[1].generation_id, Some(40));
        assert_eq!(gone.units[1].cgroup_ids, vec![40]);

        let recreated = tree(&[
            ("system.slice/ssh.socket", 31),
            ("system.slice/ssh.service", 40),
        ]);
        let again = rollup_units(&recreated, &["ssh.socket", "ssh.service"]).unwrap();
        assert_eq!(again.units[0].generation_id, Some(31));
        assert_eq!(again.units[0].cgroup_ids, vec![31]);
        assert_eq!(again.units[1].generation_id, Some(40));

        let previous = [UnitSlot {
            unit: "ssh.socket".to_string(),
            generation_id: 30,
            rx_bytes: 100,
            tx_bytes: 8,
        }];
        let observed = [UnitSlot {
            unit: "ssh.socket".to_string(),
            generation_id: 31,
            rx_bytes: 140,
            tx_bytes: 9,
        }];
        let planned = flush_then_reset(&previous, &observed).unwrap();
        assert_eq!(
            planned.samples[0].entity,
            EntityKey::Service("ssh.socket".to_string())
        );
        assert_eq!(planned.samples[0].generation_id, 30);
        assert_eq!(planned.samples[0].rx_bytes, 140);
        assert_eq!(planned.slots[0].generation_id, 31);
        assert_eq!(planned.slots[0].rx_bytes, 0);
        assert_eq!(planned.slots[0].tx_bytes, 0);

        let dropped = flush_then_reset(&previous, &[]).unwrap();
        assert!(dropped.slots.is_empty());
        assert_eq!(dropped.samples.len(), 1);
        assert_eq!(dropped.samples[0].generation_id, 30);
        assert_eq!(dropped.samples[0].rx_bytes, 100);
        assert_eq!(dropped.samples[0].tx_bytes, 8);
    }

    #[test]
    fn unattributed_keeps_signed_difference_and_is_not_stored() {
        let positive = unattributed(
            TrafficBytes::new(1_000, 500),
            &[TrafficBytes::new(200, 50), TrafficBytes::new(50, 25)],
        )
        .unwrap();
        assert_eq!(
            positive,
            SignedTraffic {
                rx_bytes: 750,
                tx_bytes: 425
            }
        );

        let mixed = unattributed(TrafficBytes::new(100, 10), &[TrafficBytes::new(40, 50)]).unwrap();
        assert_eq!(mixed.rx_bytes, 60);
        assert_eq!(mixed.tx_bytes, -40);
        assert!(mixed.tx_bytes < 0);

        let negative = unattributed(
            TrafficBytes::new(100, 40),
            &[TrafficBytes::new(80, 70), TrafficBytes::new(50, 5)],
        )
        .unwrap();
        assert_eq!(negative.rx_bytes, -30);
        assert_eq!(negative.tx_bytes, -35);

        let same = unattributed(TrafficBytes::new(3, 4), &[]).unwrap();
        assert_eq!(same.rx_bytes, 3);
        assert_eq!(same.tx_bytes, 4);

        let mut day = DayBucket::new(Date::constant(2026, 12, 4));
        day.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100, 40),
        );
        day.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(80, 70),
        );
        day.add_traffic(
            &EntityKey::Service("edge-proxy.service".to_string()),
            TrafficBytes::new(50, 5),
        );
        let json = serde_json::to_value(&day).unwrap();
        assert!(json.get("unattributed").is_none());
        assert!(json["services"].get("unattributed").is_none());
        assert_eq!(json["services"]["app.service"]["rx_bytes"], 80);
    }

    #[test]
    fn phase1_json_without_services_round_trips_and_other_schema_versions_fail() {
        assert_eq!(LEDGER_SCHEMA_VERSION, 1);

        let day: DayBucket = serde_json::from_str(
            r#"{"date":"2026-12-04","interfaces":{"eth0":{"rx_bytes":5,"tx_bytes":6}}}"#,
        )
        .unwrap();
        assert!(day.services.is_empty());
        let encoded = serde_json::to_string(&day).unwrap();
        assert!(!encoded.contains("services"));
        assert!(!encoded.contains("unattributed"));
        let again: DayBucket = serde_json::from_str(&encoded).unwrap();
        assert_eq!(again, day);

        let dir = temp_dir("cgroup-schema");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            store.current_path(),
            r#"{
                "schema_version": 1,
                "seq": 4,
                "cursors": {
                    "interfaces": {
                        "eth0": {
                            "boot_id": "boot-1",
                            "generation_id": 2,
                            "boot_time_ns": 1000,
                            "wall_time": "2026-12-04T00:00:00Z",
                            "rx_bytes": 10,
                            "tx_bytes": 20
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        let state = store.read_current().unwrap().unwrap();
        assert!(state.cursors.services.is_empty());
        assert_eq!(state.schema_version, 1);
        let lock = store.lock_exclusive().unwrap();
        store
            .commit(&lock, &std::collections::BTreeMap::new(), &state)
            .unwrap();
        drop(lock);
        let rewritten = fs::read_to_string(store.current_path()).unwrap();
        assert!(!rewritten.contains("services"));
        assert!(!rewritten.contains("unattributed"));
        let reread = store.read_current().unwrap().unwrap();
        assert_eq!(reread.cursors.interfaces["eth0"].rx_bytes, 10);
        assert!(reread.cursors.services.is_empty());

        fs::write(
            store.year_path(2026),
            r#"{
                "schema_version": 1,
                "year": 2026,
                "days": {
                    "2026-12-04": {
                        "date": "2026-12-04",
                        "interfaces": {"eth0": {"rx_bytes": 5, "tx_bytes": 6}}
                    }
                }
            }"#,
        )
        .unwrap();
        let year = store.read_year(2026).unwrap().unwrap();
        assert!(year.days["2026-12-04"].services.is_empty());

        fs::write(store.current_path(), r#"{"schema_version": 99, "seq": 1}"#).unwrap();
        assert!(store.read_current().is_err());
        fs::write(
            store.year_path(2026),
            r#"{"schema_version": 2, "year": 2026}"#,
        )
        .unwrap();
        assert!(store.read_year(2026).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_bfs_caps_child_names_and_reuses_root_cgroup_id() {
        let mut large = MemoryCgroupTree::default();
        // 1,024-node tree: 32 branches x 32 leaves = 1,024 leaf nodes under root.
        let mut next_id = 1u64;
        for b in 0..32 {
            for l in 0..32 {
                large
                    .insert(&format!("slice-{b:02}/node-{l:02}"), next_id)
                    .unwrap();
                next_id += 1;
            }
        }

        let missing_names: Vec<String> = (0..MAX_UNITS)
            .map(|i| format!("missing-{i:02}.service"))
            .collect();
        let missing_refs: Vec<&str> = missing_names.iter().map(String::as_str).collect();

        // Measure baseline per-unit resolve_system_unit calls vs shared rollup_units.
        let counting = CountingTree::new(&large);
        for unit in &missing_refs {
            let _ = resolve_system_unit(&counting, unit);
        }
        let baseline_child_names = counting.child_names_calls();

        counting.reset();
        let rollup = rollup_units(&counting, &missing_refs).unwrap();
        let shared_child_names = counting.child_names_calls();

        assert_eq!(rollup.units.len(), MAX_UNITS);
        assert_eq!(rollup.search_limited.len(), MAX_UNITS);
        assert!(
            shared_child_names <= MAX_RESOLVE_NODES,
            "shared BFS child_names ({shared_child_names}) exceeded MAX_RESOLVE_NODES ({MAX_RESOLVE_NODES})"
        );
        assert_eq!(
            baseline_child_names,
            shared_child_names * MAX_UNITS,
            "shared BFS should execute one walk instead of {MAX_UNITS}x walks \
             (baseline={baseline_child_names}, shared={shared_child_names})"
        );

        // Regression check: child_names does not scale with unit count M.
        counting.reset();
        let one_unit = rollup_units(&counting, &[missing_refs[0]]).unwrap();
        let one_unit_child_names = counting.child_names_calls();
        assert_eq!(one_unit.search_limited, vec![missing_names[0].clone()]);
        assert_eq!(shared_child_names, one_unit_child_names);

        // Verify root cgroup_id is queried only once per resolved unit (not repeated in collect_subtree).
        let mut with_units = MemoryCgroupTree::default();
        let mut unit_names = Vec::new();
        for i in 0..16 {
            let name = format!("sys-{i:02}.service");
            with_units
                .insert(
                    &format!("system.slice/{name}"),
                    100 + u64::try_from(i).unwrap(),
                )
                .unwrap();
            with_units
                .insert(
                    &format!("system.slice/{name}/worker.scope"),
                    200 + u64::try_from(i).unwrap(),
                )
                .unwrap();
            unit_names.push(name);
        }
        for i in 0..16 {
            let name = format!("custom-{i:02}.service");
            with_units
                .insert(
                    &format!("custom.slice/{name}"),
                    300 + u64::try_from(i).unwrap(),
                )
                .unwrap();
            with_units
                .insert(
                    &format!("custom.slice/{name}/worker.scope"),
                    400 + u64::try_from(i).unwrap(),
                )
                .unwrap();
            unit_names.push(name);
        }
        let unit_refs: Vec<&str> = unit_names.iter().map(String::as_str).collect();
        let counting_units = CountingTree::new(&with_units);
        let rolled = rollup_units(&counting_units, &unit_refs).unwrap();

        assert!(rolled.search_limited.is_empty());
        for unit in &rolled.units {
            let rel_path = unit.rel_path.as_deref().unwrap();
            assert_eq!(
                counting_units.cgroup_id_calls_for(rel_path),
                1,
                "unit root '{rel_path}' should have cgroup_id queried exactly once"
            );
            assert_eq!(unit.cgroup_ids.len(), 2);
            assert_eq!(unit.cgroup_ids[0], unit.generation_id.unwrap());
        }
    }

    #[test]
    fn skips_fallback_walk_when_all_units_exist_in_system_slice() {
        let sample = tree(&[
            ("system.slice/a.service", 10),
            ("system.slice/b.socket", 20),
            ("system.slice/b.socket/child.scope", 21),
            ("custom.slice/unrelated.service", 99),
        ]);
        let guarded = GuardedTree {
            inner: &sample,
            deny: "",
        };
        let counting = CountingTree::new(&guarded);
        let rollup = rollup_units(&counting, &["a.service", "b.socket"]).unwrap();
        assert!(rollup.search_limited.is_empty());
        assert_eq!(rollup.units[0].cgroup_ids, vec![10]);
        assert_eq!(rollup.units[1].cgroup_ids, vec![20, 21]);
        // Only the 2 unit roots + 1 child scope are queried for cgroup_id.
        assert_eq!(counting.cgroup_id_calls(), 3);
        assert_eq!(counting.cgroup_id_calls_for("system.slice/a.service"), 1);
        assert_eq!(counting.cgroup_id_calls_for("system.slice/b.socket"), 1);
        // Only collect_subtree calls child_names (never root "").
        assert_eq!(counting.child_names_calls(), 3);
    }

    #[test]
    fn shared_bfs_matches_single_unit_tie_breaking_mixed_slices_and_truncation() {
        // Tie-breaking & mixed system.slice / custom-slice units.
        let mixed = tree(&[
            ("system.slice/sys.service", 1),
            ("a/tie.service", 2),
            ("b/tie.service", 3),
            ("a/b/c/tie.service", 4),
            ("z/deep.service", 5),
            ("m/n/deep.service", 6),
            ("a/b/c/d/deep-only.service", 7),
        ]);
        let units = [
            "sys.service",
            "tie.service",
            "deep.service",
            "deep-only.service",
            "absent.service",
        ];
        let rollup = rollup_units(&mixed, &units).unwrap();
        assert!(rollup.search_limited.is_empty());
        for (idx, unit) in units.iter().enumerate() {
            let expected = resolve_system_unit(&mixed, unit).unwrap();
            assert_eq!(
                rollup.units[idx].generation_id,
                expected.as_ref().map(|r| r.cgroup_id)
            );
            assert_eq!(
                rollup.units[idx].rel_path,
                expected.as_ref().map(|r| r.rel_path.clone())
            );
        }

        // Partial matches under MAX_RESOLVE_NODES truncation and search_limited ordering.
        let mut truncated_tree = MemoryCgroupTree::default();
        truncated_tree
            .insert("system.slice/in-sys.service", 10)
            .unwrap();
        truncated_tree
            .insert("custom.slice/shallow.service", 20)
            .unwrap();
        truncated_tree
            .insert("a/b/at-trunc-depth.service", 30)
            .unwrap();
        for i in 0..2_000 {
            truncated_tree
                .insert(
                    &format!("wide/branch/n{i:04}"),
                    10_000 + u64::try_from(i).unwrap(),
                )
                .unwrap();
        }
        let trunc_units = [
            "missing-first.service",
            "in-sys.service",
            "at-trunc-depth.service",
            "shallow.service",
            "missing-last.service",
        ];
        let trunc_rollup = rollup_units(&truncated_tree, &trunc_units).unwrap();
        assert_eq!(trunc_rollup.units[0].generation_id, None);
        assert_eq!(trunc_rollup.units[1].generation_id, Some(10));
        assert_eq!(trunc_rollup.units[2].generation_id, None);
        assert_eq!(trunc_rollup.units[3].generation_id, Some(20));
        assert_eq!(
            trunc_rollup.units[3].rel_path.as_deref(),
            Some("custom.slice/shallow.service")
        );
        assert_eq!(trunc_rollup.units[4].generation_id, None);
        assert_eq!(
            trunc_rollup.search_limited,
            vec![
                "missing-first.service".to_string(),
                "at-trunc-depth.service".to_string(),
                "missing-last.service".to_string(),
            ]
        );

        // Early stop: when all unresolved units match at depth 2, do not enqueue depth 3.
        let mut early = MemoryCgroupTree::default();
        early.insert("custom.slice/one.service", 1).unwrap();
        early.insert("other.slice/two.service", 2).unwrap();
        for i in 0..2_000 {
            early
                .insert(
                    &format!("wide/branch/n{i:04}/leaf"),
                    10_000 + u64::try_from(i).unwrap(),
                )
                .unwrap();
        }
        let guarded = GuardedTree {
            inner: &early,
            deny: "wide/branch",
        };
        let early_rollup = rollup_units(&guarded, &["one.service", "two.service"]).unwrap();
        assert!(early_rollup.search_limited.is_empty());
        assert_eq!(early_rollup.units[0].generation_id, Some(1));
        assert_eq!(early_rollup.units[1].generation_id, Some(2));
    }

    #[test]
    fn resolve_units_with_options_uses_path_hints_without_bfs_and_respects_fallback_flag() {
        let mut sample = tree(&[
            ("custom.slice/sub.slice/nested.service", 42),
            ("custom.slice/sub.slice/nested.service/worker.scope", 43),
        ]);
        for i in 0..250 {
            sample
                .insert(
                    &format!("other.slice/noise-{i:03}.service"),
                    1_000 + u64::try_from(i).unwrap(),
                )
                .unwrap();
        }
        let counting = CountingTree::new(&sample);
        let hints = BTreeMap::from([(
            "nested.service".to_string(),
            "custom.slice/sub.slice/nested.service".to_string(),
        )]);

        // Nested unit hits path_hints with 0 child_names calls during resolution.
        let resolved = resolve_units_with_options(
            &counting,
            &["nested.service"],
            ResolveOptions {
                path_hints: &hints,
                allow_fallback_bfs: true,
            },
        )
        .unwrap();
        assert_eq!(counting.child_names_calls(), 0);
        assert!(resolved.search_limited.is_empty());
        let found = resolved.resolved[0].as_ref().unwrap();
        assert_eq!(found.rel_path, "custom.slice/sub.slice/nested.service");
        assert_eq!(found.cgroup_id, 42);
        assert_eq!(found.depth, 3);

        // Missing unit + nested unit with allow_fallback_bfs = false triggers 0 child_names calls.
        counting.reset();
        let fast = resolve_units_with_options(
            &counting,
            &["nested.service", "stopped.service"],
            ResolveOptions {
                path_hints: &hints,
                allow_fallback_bfs: false,
            },
        )
        .unwrap();
        assert_eq!(counting.child_names_calls(), 0);
        assert!(fast.search_limited.is_empty());
        assert_eq!(fast.resolved[0].as_ref().unwrap().cgroup_id, 42);
        assert!(fast.resolved[1].is_none());

        // Same query with allow_fallback_bfs = true traverses the tree for the missing unit.
        counting.reset();
        let full = resolve_units_with_options(
            &counting,
            &["nested.service", "stopped.service"],
            ResolveOptions {
                path_hints: &hints,
                allow_fallback_bfs: true,
            },
        )
        .unwrap();
        assert!(counting.child_names_calls() > 200);
        assert_eq!(full.resolved[0].as_ref().unwrap().cgroup_id, 42);
        assert!(full.resolved[1].is_none());
    }

    #[test]
    fn resolve_units_with_options_prefers_system_slice_and_rejects_unsafe_path_hints() {
        let sample = tree(&[
            ("system.slice/app.service", 10),
            ("custom.slice/app.service", 20),
            ("user.slice/user-1000.slice/spoof.service", 30),
            ("custom.slice/other.service", 40),
            ("a/b/c/d/e/f/g/h/too-deep.service", 50),
        ]);
        let counting = CountingTree::new(&sample);
        let hints = BTreeMap::from([
            (
                "app.service".to_string(),
                "custom.slice/app.service".to_string(),
            ),
            (
                "spoof.service".to_string(),
                "user.slice/user-1000.slice/spoof.service".to_string(),
            ),
            (
                "wrong-leaf.service".to_string(),
                "custom.slice/other.service".to_string(),
            ),
            (
                "escape.service".to_string(),
                "../system.slice/escape.service".to_string(),
            ),
            (
                "outside.service".to_string(),
                "/etc/outside.service".to_string(),
            ),
            (
                "too-deep.service".to_string(),
                "a/b/c/d/e/f/g/h/too-deep.service".to_string(),
            ),
        ]);

        let resolved = resolve_units_with_options(
            &counting,
            &[
                "app.service",
                "spoof.service",
                "wrong-leaf.service",
                "escape.service",
                "outside.service",
                "too-deep.service",
            ],
            ResolveOptions {
                path_hints: &hints,
                allow_fallback_bfs: false,
            },
        )
        .unwrap();

        assert_eq!(counting.child_names_calls(), 0);
        let app = resolved.resolved[0].as_ref().unwrap();
        assert_eq!(app.rel_path, "system.slice/app.service");
        assert_eq!(app.cgroup_id, 10);
        assert_eq!(counting.cgroup_id_calls_for("custom.slice/app.service"), 0);

        for (idx, item) in resolved.resolved.iter().enumerate().skip(1) {
            assert!(
                item.is_none(),
                "unsafe hint at index {idx} must be rejected"
            );
        }
        assert_eq!(
            counting.cgroup_id_calls_for("user.slice/user-1000.slice/spoof.service"),
            0
        );
        assert_eq!(
            counting.cgroup_id_calls_for("custom.slice/other.service"),
            0
        );
        assert_eq!(
            counting.cgroup_id_calls_for("a/b/c/d/e/f/g/h/too-deep.service"),
            0
        );
    }
}

//! Pure `#![no_std]` kernel overlay metadata index and Base<->Delta NT path mapper.
//!
//! Tracks promoted Delta paths, metadata-only tombstones, and opaque directories
//! for a single sandbox while enforcing strict isolation across concurrent boxes
//! (`\Device\<Vol>\HoltBoxes\<box_id>\FS\...`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::Bound;

use crate::path::CanonicalNtPath;

const DEVICE_PREFIX_UPPER: &[u8] = b"\\DEVICE\\";
const FS_SUBDIR_UPPER: &[u8] = b"\\FS";
const HOLTBOXES_SEG_UPPER: &[u8] = b"HOLTBOXES";

/// Classification of a canonical NT path relative to sandbox delta roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaPathMatch {
    /// Path targets a normal host path outside any sandbox delta root.
    NotInDelta,
    /// Path is already inside the calling box's `<box_root>\FS\<Vol>\...` tree.
    /// `base_canonical` is the corresponding canonical `\DEVICE\<Vol>\...` Base path.
    OwnBoxDelta { base_canonical: Option<Vec<u16>> },
    /// Path targets another sandbox's delta directory (`\Device\...\HoltBoxes\<other>`).
    OtherBoxDelta,
}

/// Formats a [`CanonicalNtPath`] into canonical uppercase `\DEVICE\<Vol>[\<seg>...]` UTF-16.
pub fn canonical_nt_utf16(path: &CanonicalNtPath) -> Option<Vec<u16>> {
    let dev = path.device_name();
    let rel = path.relative_segments();
    let total =
        DEVICE_PREFIX_UPPER.len() + dev.len() + rel.iter().map(|s| s.len() + 1).sum::<usize>();
    let mut out = Vec::new();
    out.try_reserve_exact(total).ok()?;
    for &b in DEVICE_PREFIX_UPPER {
        out.push(b as u16);
    }
    out.extend_from_slice(dev);
    for seg in rel {
        out.push(b'\\' as u16);
        out.extend_from_slice(seg);
    }
    Some(out)
}

/// Classifies `canonical` against the calling sandbox's `box_root_upper`
/// (e.g. `\DEVICE\HARDDISKVOLUME3\HOLTBOXES\<32-HEX>`).
pub fn classify_delta_path(canonical: &CanonicalNtPath, box_root_upper: &[u16]) -> DeltaPathMatch {
    let Some(full) = canonical_nt_utf16(canonical) else {
        if let Some(first_rel) = canonical.relative_segments().first()
            && eq_ascii_u16(first_rel, HOLTBOXES_SEG_UPPER)
        {
            return DeltaPathMatch::OtherBoxDelta;
        }
        return DeltaPathMatch::NotInDelta;
    };

    if full.len() >= box_root_upper.len()
        && full[..box_root_upper.len()] == *box_root_upper
        && (full.len() == box_root_upper.len() || full[box_root_upper.len()] == b'\\' as u16)
    {
        let tail = &full[box_root_upper.len()..];
        let fs_prefix_len = FS_SUBDIR_UPPER.len();
        if tail.len() > fs_prefix_len
            && eq_ascii_u16(&tail[..fs_prefix_len], FS_SUBDIR_UPPER)
            && tail[fs_prefix_len] == b'\\' as u16
        {
            let rest = &tail[fs_prefix_len + 1..];
            // Only mapped paths beneath `<box_root>\FS\<Vol>\...` classify as
            // `OwnBoxDelta`; `<box_root>`, `<box_root>\FS`, `<box_root>\FS\<Vol>`,
            // `Portal\*`, and `reg\*` fall through to the policy trie.
            if let Some(vol_sep) = rest.iter().position(|&c| c == b'\\' as u16)
                && vol_sep > 0
                && vol_sep + 1 < rest.len()
            {
                let mut base = Vec::new();
                if base
                    .try_reserve_exact(DEVICE_PREFIX_UPPER.len() + rest.len())
                    .is_ok()
                {
                    for &b in DEVICE_PREFIX_UPPER {
                        base.push(b as u16);
                    }
                    base.extend_from_slice(rest);
                    return DeltaPathMatch::OwnBoxDelta {
                        base_canonical: Some(base),
                    };
                }
            }
        }
        return DeltaPathMatch::NotInDelta;
    }

    // Block cross-box access to any other `\Device\<Vol>\HoltBoxes\*` directory.
    if let Some(first_rel) = canonical.relative_segments().first()
        && eq_ascii_u16(first_rel, HOLTBOXES_SEG_UPPER)
    {
        return DeltaPathMatch::OtherBoxDelta;
    }

    DeltaPathMatch::NotInDelta
}

/// Maps a canonical Base path `\DEVICE\<Vol>[\<seg>...]` into the sandbox's
/// Delta path `<box_root_upper>\FS\<Vol>[\<seg>...]`.
pub fn map_base_to_delta(box_root_upper: &[u16], base: &CanonicalNtPath) -> Option<Vec<u16>> {
    let dev = base.device_name();
    let rel = base.relative_segments();
    let total = box_root_upper.len()
        + FS_SUBDIR_UPPER.len()
        + 1
        + dev.len()
        + rel.iter().map(|s| s.len() + 1).sum::<usize>();
    let mut out = Vec::new();
    out.try_reserve_exact(total).ok()?;
    out.extend_from_slice(box_root_upper);
    for &b in FS_SUBDIR_UPPER {
        out.push(b as u16);
    }
    out.push(b'\\' as u16);
    out.extend_from_slice(dev);
    for seg in rel {
        out.push(b'\\' as u16);
        out.extend_from_slice(seg);
    }
    Some(out)
}

/// Returns all ordered Delta ancestor directories that must exist before
/// creating or copying `base` inside `<box_root_upper>\FS\<Vol>\...`.
pub fn delta_ancestor_dirs(
    box_root_upper: &[u16],
    base: &CanonicalNtPath,
) -> Option<Vec<Vec<u16>>> {
    let rel = base.relative_segments();
    let mut dirs = Vec::new();
    dirs.try_reserve_exact(2 + rel.len().saturating_sub(1))
        .ok()?;

    // 1. `<box_root_upper>\FS`
    let mut cur = Vec::new();
    cur.try_reserve_exact(box_root_upper.len() + FS_SUBDIR_UPPER.len())
        .ok()?;
    cur.extend_from_slice(box_root_upper);
    for &b in FS_SUBDIR_UPPER {
        cur.push(b as u16);
    }
    dirs.push(try_clone_u16(&cur)?);

    // 2. `<box_root_upper>\FS\<Vol>`
    cur.try_reserve(1 + base.device_name().len()).ok()?;
    cur.push(b'\\' as u16);
    cur.extend_from_slice(base.device_name());
    dirs.push(try_clone_u16(&cur)?);

    // 3. Intermediate directories above the final leaf segment.
    if rel.len() > 1 {
        for seg in &rel[..rel.len() - 1] {
            cur.try_reserve(1 + seg.len()).ok()?;
            cur.push(b'\\' as u16);
            cur.extend_from_slice(seg);
            dirs.push(try_clone_u16(&cur)?);
        }
    }
    Some(dirs)
}

/// Tracks deleted host registry values `(key_upper, value_name_upper)` that
/// must remain hidden when merging overlay and host registry value lists.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RegValueTombstones {
    by_key: BTreeMap<Vec<u16>, BTreeSet<Vec<u16>>>,
}

impl RegValueTombstones {
    pub const fn new() -> Self {
        Self {
            by_key: BTreeMap::new(),
        }
    }

    /// Records a value tombstone for `(key_upper, val_upper)`.
    pub fn insert(&mut self, key_upper: Vec<u16>, val_upper: Vec<u16>) {
        if let Some(vals) = self.by_key.get_mut(key_upper.as_slice()) {
            vals.insert(val_upper);
            return;
        }
        let mut vals = BTreeSet::new();
        vals.insert(val_upper);
        self.by_key.insert(key_upper, vals);
    }

    /// Removes a value tombstone, returning `true` if one existed.
    pub fn remove(&mut self, key_upper: &[u16], val_upper: &[u16]) -> bool {
        let Some(vals) = self.by_key.get_mut(key_upper) else {
            return false;
        };
        let removed = vals.remove(val_upper);
        if vals.is_empty() {
            self.by_key.remove(key_upper);
        }
        removed
    }

    /// Returns `true` if `(key_upper, val_upper)` is tombstoned.
    pub fn contains(&self, key_upper: &[u16], val_upper: &[u16]) -> bool {
        self.by_key
            .get(key_upper)
            .is_some_and(|vals| vals.contains(val_upper))
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_key.values().map(BTreeSet::len).sum()
    }

    /// Iterates over all `(key_upper, val_upper)` tombstones in canonical order.
    pub fn iter(&self) -> impl Iterator<Item = (&[u16], &[u16])> {
        self.by_key
            .iter()
            .flat_map(|(k, vals)| vals.iter().map(move |v| (k.as_slice(), v.as_slice())))
    }

    /// Removes all value tombstones at or beneath `key_upper`.
    pub fn prune_key_descendants(&mut self, key_upper: &[u16]) {
        self.by_key.remove(key_upper);
        let mut prefix = Vec::new();
        if prefix.try_reserve_exact(key_upper.len() + 1).is_err() {
            self.by_key.retain(|k, _| {
                !(k.len() > key_upper.len()
                    && k.starts_with(key_upper)
                    && k[key_upper.len()] == b'\\' as u16)
            });
            return;
        }
        prefix.extend_from_slice(key_upper);
        prefix.push(b'\\' as u16);

        let mut to_remove = Vec::new();
        for k in self
            .by_key
            .range::<[u16], _>((Bound::Included(prefix.as_slice()), Bound::Unbounded))
            .map(|(k, _)| k)
        {
            if !k.starts_with(&prefix) {
                break;
            }
            let Some(cloned) = try_clone_u16(k) else {
                self.by_key.retain(|entry, _| !entry.starts_with(&prefix));
                return;
            };
            if to_remove.try_reserve(1).is_err() {
                self.by_key.retain(|entry, _| !entry.starts_with(&prefix));
                return;
            }
            to_remove.push(cloned);
        }
        for k in to_remove {
            self.by_key.remove(&k);
        }
    }

    fn prepare_rekey(&self, from_key: &[u16], to_key: &[u16]) -> Option<ValueRekeyPlan> {
        let mut plan = Vec::new();
        if self.by_key.contains_key(from_key) {
            let old = try_clone_u16(from_key)?;
            let new = try_clone_u16(to_key)?;
            plan.try_reserve(1).ok()?;
            plan.push((old, new, None));
        }

        let mut prefix = Vec::new();
        prefix.try_reserve_exact(from_key.len() + 1).ok()?;
        prefix.extend_from_slice(from_key);
        prefix.push(b'\\' as u16);

        for found in self
            .by_key
            .range::<[u16], _>((Bound::Included(prefix.as_slice()), Bound::Unbounded))
            .map(|(k, _)| k)
        {
            if !found.starts_with(&prefix) {
                break;
            }
            let old = try_clone_u16(found)?;
            let new_len = to_key.len().checked_add(found.len() - from_key.len())?;
            let mut new = Vec::new();
            new.try_reserve_exact(new_len).ok()?;
            new.extend_from_slice(to_key);
            new.extend_from_slice(&found[from_key.len()..]);
            plan.try_reserve(1).ok()?;
            plan.push((old, new, None));
        }
        Some(plan)
    }

    fn apply_rekey(&mut self, mut plan: ValueRekeyPlan) {
        // Two-pass remove-then-insert prevents overlapping source/destination
        // renames from moving entries twice.
        for (old, _, slot) in &mut plan {
            *slot = self.by_key.remove(old);
        }
        for (_, new, slot) in plan {
            if let Some(vals) = slot {
                match self.by_key.get_mut(&new) {
                    Some(existing) => existing.extend(vals),
                    None => {
                        self.by_key.insert(new, vals);
                    }
                }
            }
        }
    }
}

/// Per-box kernel metadata tracking Delta promotions, tombstones, and opaque directories.
#[derive(Debug, Default)]
pub struct BoxOverlayIndex {
    promoted: BTreeSet<Vec<u16>>,
    tombstones: BTreeSet<Vec<u16>>,
    opaque_dirs: BTreeSet<Vec<u16>>,
    delete_stubs: BTreeSet<Vec<u16>>,
    value_tombstones: RegValueTombstones,
}

impl BoxOverlayIndex {
    pub const fn new() -> Self {
        Self {
            promoted: BTreeSet::new(),
            tombstones: BTreeSet::new(),
            opaque_dirs: BTreeSet::new(),
            delete_stubs: BTreeSet::new(),
            value_tombstones: RegValueTombstones::new(),
        }
    }

    /// Returns `true` if `base_upper` currently resides in the box's Delta layer.
    pub fn is_promoted(&self, base_upper: &[u16]) -> bool {
        self.promoted.contains(base_upper)
    }

    /// Returns `true` if `base_upper` has a zero-byte Delta handle stub created
    /// solely to satisfy Low-IL `DELETE` open semantics without copying Base data.
    pub fn is_delete_stub(&self, base_upper: &[u16]) -> bool {
        self.delete_stubs.contains(base_upper)
    }

    /// Returns `true` if direct child `child_upper` inside `dir_upper` is an
    /// unpromoted zero-byte delete stub that must not shadow Base metadata.
    pub fn is_unpromoted_delete_stub(&self, dir_upper: &[u16], child_upper: &[u16]) -> bool {
        contains_joined(&self.delete_stubs, dir_upper, child_upper)
            && !contains_joined(&self.promoted, dir_upper, child_upper)
    }

    /// Marks `base_upper` as having a zero-byte Delta delete stub.
    pub fn mark_delete_stub(&mut self, base_upper: Vec<u16>) {
        self.delete_stubs.insert(base_upper);
    }

    /// Returns `true` if the Base entry at `base_upper` is hidden by a tombstone
    /// or an opaque ancestor directory.
    pub fn is_base_hidden(&self, base_upper: &[u16]) -> bool {
        if self.tombstones.contains(base_upper) {
            return true;
        }
        let mut idx = base_upper.len();
        while let Some(slash) = rfind_backslash(&base_upper[..idx]) {
            let ancestor = &base_upper[..slash];
            if ancestor.len() <= DEVICE_PREFIX_UPPER.len() {
                break;
            }
            if self.tombstones.contains(ancestor) || self.opaque_dirs.contains(ancestor) {
                return true;
            }
            idx = slash;
        }
        false
    }

    /// Records that `base_upper` has been promoted/created in the Delta layer.
    pub fn mark_promoted(&mut self, base_upper: Vec<u16>, is_dir: bool) {
        let opaque_key = if is_dir && self.tombstones.contains(base_upper.as_slice()) {
            try_clone_u16(&base_upper)
        } else {
            None
        };
        self.delete_stubs.remove(base_upper.as_slice());
        self.tombstones.remove(base_upper.as_slice());
        if let Some(key) = opaque_key {
            self.opaque_dirs.insert(key);
        }
        self.promoted.insert(base_upper);
    }

    /// Returns `true` if `base_upper` is a directory recreated over a deleted
    /// Base directory, so none of its Base children are visible.
    pub fn is_opaque(&self, base_upper: &[u16]) -> bool {
        self.opaque_dirs.contains(base_upper)
    }

    /// Marks `base_upper` as an opaque directory directly (e.g. during journal replay).
    pub fn mark_opaque(&mut self, base_upper: Vec<u16>) {
        self.opaque_dirs.insert(base_upper);
    }

    /// Removes `base_upper` from `opaque_dirs`.
    pub fn clear_opaque(&mut self, base_upper: &[u16]) {
        self.opaque_dirs.remove(base_upper);
    }

    /// Removes `base_upper` from `tombstones`.
    pub fn clear_tombstone(&mut self, base_upper: &[u16]) {
        self.tombstones.remove(base_upper);
    }

    /// Records a registry value tombstone for `(key_upper, val_upper)`.
    pub fn mark_value_tombstone(&mut self, key_upper: Vec<u16>, val_upper: Vec<u16>) {
        self.value_tombstones.insert(key_upper, val_upper);
    }

    /// Removes a registry value tombstone for `(key_upper, val_upper)`.
    pub fn clear_value_tombstone(&mut self, key_upper: &[u16], val_upper: &[u16]) -> bool {
        self.value_tombstones.remove(key_upper, val_upper)
    }

    /// Returns `true` if `(key_upper, val_upper)` is hidden by a value tombstone.
    pub fn is_value_tombstoned(&self, key_upper: &[u16], val_upper: &[u16]) -> bool {
        self.value_tombstones.contains(key_upper, val_upper)
    }

    /// Returns the registry value-tombstone table.
    pub fn value_tombstones(&self) -> &RegValueTombstones {
        &self.value_tombstones
    }

    /// Iterates over promoted uppercase paths.
    pub fn promoted_entries(&self) -> impl Iterator<Item = &[u16]> {
        self.promoted.iter().map(Vec::as_slice)
    }

    /// Iterates over tombstoned uppercase paths.
    pub fn tombstone_entries(&self) -> impl Iterator<Item = &[u16]> {
        self.tombstones.iter().map(Vec::as_slice)
    }

    /// Iterates over opaque directory uppercase paths.
    pub fn opaque_entries(&self) -> impl Iterator<Item = &[u16]> {
        self.opaque_dirs.iter().map(Vec::as_slice)
    }

    /// Forgets that `base_upper` has a Delta copy (promoted or delete stub),
    /// leaving tombstones and opaque state untouched.
    pub fn forget_promotion(&mut self, base_upper: &[u16]) {
        self.promoted.remove(base_upper);
        self.delete_stubs.remove(base_upper);
    }

    /// Records a completed rename of `src` to `dst` inside the Delta layer.
    ///
    /// Equal keys (a case-only rename) keep the entry promoted and hide
    /// nothing. A directory rename moves every overlay entry beneath `src` to
    /// the same relative place beneath `dst` before `src` is tombstoned.
    pub fn commit_rename(&mut self, src: &[u16], dst: Vec<u16>, is_dir: bool) {
        if src == dst.as_slice() {
            self.mark_promoted(dst, is_dir);
            return;
        }
        if is_dir {
            // Pre-allocate all descendant replacement keys across every tracked
            // set and registry value tombstones so OOM can never split a subtree.
            let Some(plan) = prepare_subtree_rekey(
                [
                    &self.promoted,
                    &self.tombstones,
                    &self.opaque_dirs,
                    &self.delete_stubs,
                ],
                src,
                &dst,
            ) else {
                return;
            };
            let Some(val_plan) = self.value_tombstones.prepare_rekey(src, &dst) else {
                return;
            };
            let [prom_pairs, tomb_pairs, opaq_pairs, stub_pairs] = plan;
            for (_, new_key) in &tomb_pairs {
                self.promoted.remove(new_key);
                self.opaque_dirs.remove(new_key);
                self.delete_stubs.remove(new_key);
                self.value_tombstones.prune_key_descendants(new_key);
            }
            for (_, new_key) in &prom_pairs {
                self.tombstones.remove(new_key);
                self.delete_stubs.remove(new_key);
            }
            apply_rekey(&mut self.promoted, prom_pairs);
            apply_rekey(&mut self.tombstones, tomb_pairs);
            apply_rekey(&mut self.opaque_dirs, opaq_pairs);
            apply_rekey(&mut self.delete_stubs, stub_pairs);
            self.value_tombstones.apply_rekey(val_plan);
        }
        let src_key = try_clone_u16(src);
        self.mark_promoted(dst, is_dir);
        if let Some(key) = src_key {
            self.mark_tombstone(key);
        } else {
            // Without a tombstone the source must at least stop resolving to
            // its moved Delta copy.
            self.forget_promotion(src);
        }
    }

    /// Records a metadata tombstone for `base_upper`, hiding the Base entry and
    /// pruning any promoted descendants beneath it.
    pub fn mark_tombstone(&mut self, base_upper: Vec<u16>) {
        self.delete_stubs.remove(base_upper.as_slice());
        self.promoted.remove(base_upper.as_slice());
        self.opaque_dirs.remove(base_upper.as_slice());
        prune_descendants(&mut self.promoted, &base_upper);
        prune_descendants(&mut self.opaque_dirs, &base_upper);
        prune_descendants(&mut self.delete_stubs, &base_upper);
        self.value_tombstones.prune_key_descendants(&base_upper);
        self.tombstones.insert(base_upper);
    }

    /// Returns `true` if a direct Base child `child_upper` inside `dir_upper`
    /// must be filtered out of directory listings.
    pub fn is_base_child_hidden(&self, dir_upper: &[u16], child_upper: &[u16]) -> bool {
        if self.opaque_dirs.contains(dir_upper) || self.is_base_hidden(dir_upper) {
            return true;
        }
        contains_joined(&self.tombstones, dir_upper, child_upper)
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }
}

fn contains_joined(set: &BTreeSet<Vec<u16>>, dir_upper: &[u16], child_upper: &[u16]) -> bool {
    if set.is_empty() {
        return false;
    }
    let Some(needed) = dir_upper
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(child_upper.len()))
    else {
        return false;
    };
    let mut stack_buf = [0u16; 512];
    if needed <= stack_buf.len() {
        stack_buf[..dir_upper.len()].copy_from_slice(dir_upper);
        stack_buf[dir_upper.len()] = b'\\' as u16;
        stack_buf[dir_upper.len() + 1..needed].copy_from_slice(child_upper);
        return set.contains(&stack_buf[..needed]);
    }
    set.range::<[u16], _>((Bound::Excluded(dir_upper), Bound::Unbounded))
        .take_while(|e| e.starts_with(dir_upper))
        .any(|e| {
            e.len() == needed
                && e[dir_upper.len()] == b'\\' as u16
                && &e[dir_upper.len() + 1..] == child_upper
        })
}

fn try_clone_u16(slice: &[u16]) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    out.try_reserve_exact(slice.len()).ok()?;
    out.extend_from_slice(slice);
    Some(out)
}

fn prune_descendants(set: &mut BTreeSet<Vec<u16>>, prefix_dir: &[u16]) {
    let mut prefix = Vec::new();
    if prefix.try_reserve_exact(prefix_dir.len() + 1).is_err() {
        set.retain(|e| {
            !(e.len() > prefix_dir.len()
                && e.starts_with(prefix_dir)
                && e[prefix_dir.len()] == b'\\' as u16)
        });
        return;
    }
    prefix.extend_from_slice(prefix_dir);
    prefix.push(b'\\' as u16);

    let mut to_remove = Vec::new();
    for entry in set.range::<[u16], _>((Bound::Included(prefix.as_slice()), Bound::Unbounded)) {
        if !entry.starts_with(&prefix) {
            break;
        }
        let Some(cloned) = try_clone_u16(entry) else {
            set.retain(|e| !e.starts_with(&prefix));
            return;
        };
        if to_remove.try_reserve(1).is_err() {
            set.retain(|e| !e.starts_with(&prefix));
            return;
        }
        to_remove.push(cloned);
    }
    for item in to_remove {
        set.remove(&item);
    }
}

type RekeyPairs = Vec<(Vec<u16>, Vec<u16>)>;
type ValueRekeyPlan = Vec<(Vec<u16>, Vec<u16>, Option<BTreeSet<Vec<u16>>>)>;

fn prepare_subtree_rekey(
    sets: [&BTreeSet<Vec<u16>>; 4],
    from_dir: &[u16],
    to_dir: &[u16],
) -> Option<[RekeyPairs; 4]> {
    let mut prefix = Vec::new();
    prefix.try_reserve_exact(from_dir.len() + 1).ok()?;
    prefix.extend_from_slice(from_dir);
    prefix.push(b'\\' as u16);

    let p0 = prepare_rekey(sets[0], &prefix, from_dir.len(), to_dir)?;
    let p1 = prepare_rekey(sets[1], &prefix, from_dir.len(), to_dir)?;
    let p2 = prepare_rekey(sets[2], &prefix, from_dir.len(), to_dir)?;
    let p3 = prepare_rekey(sets[3], &prefix, from_dir.len(), to_dir)?;
    Some([p0, p1, p2, p3])
}

/// Prepares `(old_key, new_key)` replacements for every descendant under `prefix`
/// before any set is mutated.
fn prepare_rekey(
    set: &BTreeSet<Vec<u16>>,
    prefix: &[u16],
    from_len: usize,
    to_dir: &[u16],
) -> Option<RekeyPairs> {
    let mut pairs = Vec::new();
    for found in set.range::<[u16], _>((Bound::Included(prefix), Bound::Unbounded)) {
        if !found.starts_with(prefix) {
            break;
        }
        let old = try_clone_u16(found)?;
        let new_len = to_dir.len().checked_add(found.len() - from_len)?;
        let mut new = Vec::new();
        new.try_reserve_exact(new_len).ok()?;
        new.extend_from_slice(to_dir);
        new.extend_from_slice(&found[from_len..]);
        pairs.try_reserve(1).ok()?;
        pairs.push((old, new));
    }
    Some(pairs)
}

fn apply_rekey(set: &mut BTreeSet<Vec<u16>>, pairs: RekeyPairs) {
    for (old, new) in pairs {
        set.remove(&old);
        set.insert(new);
    }
}

fn rfind_backslash(units: &[u16]) -> Option<usize> {
    units.iter().rposition(|&c| c == b'\\' as u16)
}

fn eq_ascii_u16(units: &[u16], ascii: &[u8]) -> bool {
    units.len() == ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&cu, &b)| cu == b as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn u16s(s: &str) -> Vec<u16> {
        CanonicalNtPath::parse_str(s)
            .ok()
            .and_then(|p| canonical_nt_utf16(&p))
            .unwrap()
    }

    #[test]
    fn maps_base_to_delta_and_enforces_cross_box_boundary() {
        let box_a_root =
            u16s(r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let base =
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume4\Games\Config\app.ini").unwrap();

        let delta = map_base_to_delta(&box_a_root, &base).unwrap();
        let delta_parsed = CanonicalNtPath::parse_utf16(&delta).unwrap();

        // Own delta path maps cleanly back to canonical Base path.
        assert_eq!(
            classify_delta_path(&delta_parsed, &box_a_root),
            DeltaPathMatch::OwnBoxDelta {
                base_canonical: Some(u16s(r"\Device\HarddiskVolume4\Games\Config\app.ini")),
            }
        );

        // Non-FS paths under `<box_root>` must evaluate the policy trie rather
        // than taking the `OwnBoxDelta` fast path.
        for non_delta in [
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\FS",
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\FS\HarddiskVolume4",
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\FS\evil.txt",
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\Portal\In",
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\Portal\In\clip.txt",
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\Portal\Out\dump.bin",
            r"\Device\HarddiskVolume3\HoltBoxes\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\reg\overlay.hiv",
        ] {
            let p = CanonicalNtPath::parse_str(non_delta).unwrap();
            assert_eq!(
                classify_delta_path(&p, &box_a_root),
                DeltaPathMatch::NotInDelta,
                "expected NotInDelta for {non_delta}"
            );
        }

        // Box B attempting to open Box A's delta path is blocked.
        let box_b_root =
            u16s(r"\Device\HarddiskVolume3\HoltBoxes\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(
            classify_delta_path(&delta_parsed, &box_b_root),
            DeltaPathMatch::OtherBoxDelta
        );

        // Ancestor dir creation list excludes the leaf file itself.
        let dirs = delta_ancestor_dirs(&box_a_root, &base).unwrap();
        assert_eq!(dirs.len(), 4);
        assert!(String::from_utf16_lossy(&dirs[0]).ends_with(r"\FS"));
        assert!(String::from_utf16_lossy(&dirs[1]).ends_with(r"\FS\HARDDISKVOLUME4"));
        assert!(String::from_utf16_lossy(&dirs[2]).ends_with(r"\FS\HARDDISKVOLUME4\GAMES"));
        assert!(String::from_utf16_lossy(&dirs[3]).ends_with(r"\FS\HARDDISKVOLUME4\GAMES\CONFIG"));
    }

    #[test]
    fn overlay_index_tracks_promotions_tombstones_and_opaque_dirs() {
        let mut idx = BoxOverlayIndex::new();
        let dir = u16s(r"\Device\HarddiskVolume3\AppData\Sub");
        let child = u16s(r"\Device\HarddiskVolume3\AppData\Sub\old.dat");
        let fresh = u16s(r"\Device\HarddiskVolume3\AppData\Sub\new.dat");

        // Deleting a directory tombstones it and hides its Base children.
        idx.mark_tombstone(dir.clone());
        assert!(idx.is_base_hidden(&dir));
        assert!(idx.is_base_hidden(&child));

        // Recreating the directory marks it opaque so old Base children remain hidden.
        idx.mark_promoted(dir.clone(), true);
        assert!(idx.is_promoted(&dir));
        assert!(!idx.is_base_hidden(&dir));
        assert!(idx.is_base_hidden(&child));
        assert!(idx.is_base_child_hidden(
            &dir,
            &[
                b'O' as u16,
                b'L' as u16,
                b'D' as u16,
                b'.' as u16,
                b'D' as u16,
                b'A' as u16,
                b'T' as u16
            ]
        ));

        // Creating a new file inside the opaque directory is visible in Delta
        // while any unpromoted Base file at that path remains hidden.
        idx.mark_promoted(fresh.clone(), false);
        assert!(idx.is_promoted(&fresh));
        assert!(idx.is_base_hidden(&fresh));

        // Unpromoted delete stubs are tracked until promoted or forgotten.
        let stub = u16s(r"\Device\HarddiskVolume3\AppData\Sub\stub.dat");
        let stub_leaf = [
            b'S' as u16,
            b'T' as u16,
            b'U' as u16,
            b'B' as u16,
            b'.' as u16,
            b'D' as u16,
            b'A' as u16,
            b'T' as u16,
        ];
        idx.mark_delete_stub(stub.clone());
        assert!(idx.is_unpromoted_delete_stub(&dir, &stub_leaf));
        idx.mark_promoted(stub, false);
        assert!(!idx.is_unpromoted_delete_stub(&dir, &stub_leaf));

        // Direct tombstone lookup works for paths exceeding the stack buffer.
        let long_seg: alloc::string::String = "A".repeat(600);
        let long_dir = u16s(r"\Device\HarddiskVolume3\Long");
        let long_child_u16: Vec<u16> = long_seg.encode_utf16().collect();
        let mut long_full = long_dir.clone();
        long_full.push(b'\\' as u16);
        long_full.extend_from_slice(&long_child_u16);
        idx.mark_tombstone(long_full);
        assert!(idx.is_base_child_hidden(&long_dir, &long_child_u16));
        assert!(!idx.is_base_child_hidden(&long_dir, &[b'B' as u16]));
    }

    #[test]
    fn case_only_rename_keeps_the_entry_visible() {
        let mut idx = BoxOverlayIndex::new();
        let src = u16s(r"\Device\HarddiskVolume3\Docs\readme.txt");
        let dst = u16s(r"\Device\HarddiskVolume3\Docs\README.txt");
        assert_eq!(src, dst);

        idx.commit_rename(&src, dst.clone(), false);
        assert!(idx.is_promoted(&dst));
        assert!(!idx.is_base_hidden(&dst));
        assert_eq!(idx.tombstone_count(), 0);
    }

    #[test]
    fn directory_rename_carries_its_overlay_subtree() {
        let mut idx = BoxOverlayIndex::new();
        let src = u16s(r"\Device\HarddiskVolume3\Work\Old");
        let dst = u16s(r"\Device\HarddiskVolume3\Work\New");
        let child = u16s(r"\Device\HarddiskVolume3\Work\Old\a.txt");
        let nested = u16s(r"\Device\HarddiskVolume3\Work\Old\Sub\b.txt");
        let gone = u16s(r"\Device\HarddiskVolume3\Work\Old\deleted.txt");
        let sibling = u16s(r"\Device\HarddiskVolume3\Work\OldSibling\c.txt");
        idx.mark_promoted(src.clone(), true);
        idx.mark_promoted(child.clone(), false);
        idx.mark_promoted(nested.clone(), false);
        idx.mark_tombstone(gone.clone());
        idx.mark_promoted(sibling.clone(), false);

        idx.commit_rename(&src, dst.clone(), true);

        let moved = |p: &str| u16s(p);
        assert!(idx.is_promoted(&dst));
        assert!(idx.is_promoted(&moved(r"\Device\HarddiskVolume3\Work\New\a.txt")));
        assert!(idx.is_promoted(&moved(r"\Device\HarddiskVolume3\Work\New\Sub\b.txt")));
        assert!(idx.is_base_hidden(&moved(r"\Device\HarddiskVolume3\Work\New\deleted.txt")));
        assert!(!idx.is_promoted(&child));
        assert!(!idx.is_promoted(&nested));
        assert!(idx.is_base_hidden(&src));
        // A sibling that merely shares the name prefix is untouched.
        assert!(idx.is_promoted(&sibling));
        assert!(!idx.is_base_hidden(&sibling));

        // Renaming a directory containing a tombstoned child over a destination
        // that previously had a promoted child at that relative path keeps
        // `tombstones` and `promoted` strictly disjoint.
        let mut idx2 = BoxOverlayIndex::new();
        let src_dir = u16s(r"\Device\HarddiskVolume3\AppData\Sub");
        let src_tomb = u16s(r"\Device\HarddiskVolume3\AppData\Sub\b.txt");
        let dst_dir = u16s(r"\Device\HarddiskVolume3\AppData\Dest");
        let dst_prom = u16s(r"\Device\HarddiskVolume3\AppData\Dest\b.txt");
        idx2.mark_promoted(dst_prom.clone(), false);
        idx2.mark_tombstone(src_tomb);
        idx2.commit_rename(&src_dir, dst_dir, true);
        assert!(idx2.is_base_hidden(&dst_prom));
        assert!(!idx2.is_promoted(&dst_prom));
    }

    #[test]
    fn registry_rename_preserves_value_tombstones_on_root_and_subkeys() {
        let mut idx = BoxOverlayIndex::new();
        let src = r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP\OLD"
            .encode_utf16()
            .collect::<Vec<_>>();
        let src_sub = r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP\OLD\SUB"
            .encode_utf16()
            .collect::<Vec<_>>();
        let dst = r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP\NEW"
            .encode_utf16()
            .collect::<Vec<_>>();
        let dst_sub = r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP\NEW\SUB"
            .encode_utf16()
            .collect::<Vec<_>>();
        let sibling = r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP\OLD2"
            .encode_utf16()
            .collect::<Vec<_>>();
        let val_root = "TOKEN".encode_utf16().collect::<Vec<_>>();
        let val_sub = "SECRET".encode_utf16().collect::<Vec<_>>();
        let val_sib = "KEEP".encode_utf16().collect::<Vec<_>>();

        idx.mark_promoted(src.clone(), true);
        idx.mark_promoted(src_sub.clone(), true);
        idx.mark_value_tombstone(src.clone(), val_root.clone());
        idx.mark_value_tombstone(src_sub.clone(), val_sub.clone());
        idx.mark_value_tombstone(sibling.clone(), val_sib.clone());

        idx.commit_rename(&src, dst.clone(), true);

        assert!(idx.is_value_tombstoned(&dst, &val_root));
        assert!(idx.is_value_tombstoned(&dst_sub, &val_sub));
        assert!(!idx.is_value_tombstoned(&src, &val_root));
        assert!(!idx.is_value_tombstoned(&src_sub, &val_sub));
        assert!(idx.is_value_tombstoned(&sibling, &val_sib));
    }
}

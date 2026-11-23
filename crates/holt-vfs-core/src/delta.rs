//! Pure `#![no_std]` kernel overlay metadata index and Base<->Delta NT path mapper.
//!
//! Tracks promoted Delta paths, metadata-only tombstones, and opaque directories
//! for a single sandbox while enforcing strict isolation across concurrent boxes
//! (`\Device\<Vol>\HoltBoxes\<box_id>\FS\...`).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::path::CanonicalNtPath;

const DEVICE_PREFIX_UPPER: &[u8] = b"\\DEVICE\\";
const FS_SUBDIR_UPPER: &[u8] = b"\\FS";
const HOLTBOXES_SEG_UPPER: &[u8] = b"HOLTBOXES";

/// Classification of a canonical NT path relative to sandbox delta roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaPathMatch {
    /// Path targets a normal host path outside any sandbox delta root.
    NotInDelta,
    /// Path is already inside the calling box's `<box_root>\FS\...` tree.
    /// `base_canonical` is the corresponding canonical `\DEVICE\<Vol>\...` Base path,
    /// or `None` for `<box_root>` / `<box_root>\FS` itself.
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
            if !rest.is_empty() {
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
        return DeltaPathMatch::OwnBoxDelta {
            base_canonical: None,
        };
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
    dirs.push(cur.clone());

    // 2. `<box_root_upper>\FS\<Vol>`
    cur.try_reserve(1 + base.device_name().len()).ok()?;
    cur.push(b'\\' as u16);
    cur.extend_from_slice(base.device_name());
    dirs.push(cur.clone());

    // 3. Intermediate directories above the final leaf segment.
    if rel.len() > 1 {
        for seg in &rel[..rel.len() - 1] {
            cur.try_reserve(1 + seg.len()).ok()?;
            cur.push(b'\\' as u16);
            cur.extend_from_slice(seg);
            dirs.push(cur.clone());
        }
    }
    Some(dirs)
}

/// Per-box kernel metadata tracking Delta promotions, tombstones, and opaque directories.
#[derive(Debug, Default)]
pub struct BoxOverlayIndex {
    promoted: BTreeSet<Vec<u16>>,
    tombstones: BTreeSet<Vec<u16>>,
    opaque_dirs: BTreeSet<Vec<u16>>,
    delete_stubs: BTreeSet<Vec<u16>>,
}

impl BoxOverlayIndex {
    pub const fn new() -> Self {
        Self {
            promoted: BTreeSet::new(),
            tombstones: BTreeSet::new(),
            opaque_dirs: BTreeSet::new(),
            delete_stubs: BTreeSet::new(),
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
        self.delete_stubs.remove(base_upper.as_slice());
        let was_tombstoned = self.tombstones.remove(base_upper.as_slice());
        if was_tombstoned && is_dir {
            self.opaque_dirs.insert(base_upper.clone());
        }
        self.promoted.insert(base_upper);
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
        self.tombstones.insert(base_upper);
    }

    /// Returns `true` if a direct Base child `child_upper` inside `dir_upper`
    /// must be filtered out of directory listings.
    pub fn is_base_child_hidden(&self, dir_upper: &[u16], child_upper: &[u16]) -> bool {
        if self.opaque_dirs.contains(dir_upper) || self.is_base_hidden(dir_upper) {
            return true;
        }
        let Some(full) = join_child(dir_upper, child_upper) else {
            return false;
        };
        self.tombstones.contains(&full)
    }

    /// Returns direct promoted child names (uppercase UTF-16 leaf segments) inside `dir_upper`.
    pub fn direct_promoted_children(&self, dir_upper: &[u16]) -> Vec<Vec<u16>> {
        let mut prefix = Vec::new();
        if prefix.try_reserve_exact(dir_upper.len() + 1).is_err() {
            return Vec::new();
        }
        prefix.extend_from_slice(dir_upper);
        prefix.push(b'\\' as u16);

        let mut out = Vec::new();
        for entry in self.promoted.range(prefix.clone()..) {
            if !entry.starts_with(&prefix) {
                break;
            }
            let rest = &entry[prefix.len()..];
            if !rest.is_empty() && !rest.contains(&(b'\\' as u16)) {
                out.push(rest.to_vec());
            }
        }
        out
    }

    pub fn promoted_count(&self) -> usize {
        self.promoted.len()
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }
}

fn join_child(dir_upper: &[u16], child_upper: &[u16]) -> Option<Vec<u16>> {
    let mut full = Vec::new();
    full.try_reserve_exact(dir_upper.len() + 1 + child_upper.len())
        .ok()?;
    full.extend_from_slice(dir_upper);
    full.push(b'\\' as u16);
    full.extend_from_slice(child_upper);
    Some(full)
}

fn prune_descendants(set: &mut BTreeSet<Vec<u16>>, prefix_dir: &[u16]) {
    let mut prefix = Vec::new();
    if prefix.try_reserve_exact(prefix_dir.len() + 1).is_err() {
        return;
    }
    prefix.extend_from_slice(prefix_dir);
    prefix.push(b'\\' as u16);

    let to_remove: Vec<Vec<u16>> = set
        .range(prefix.clone()..)
        .take_while(|e| e.starts_with(&prefix))
        .cloned()
        .collect();
    for item in to_remove {
        set.remove(&item);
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

        // Creating a new file inside the opaque directory is visible in Delta.
        idx.mark_promoted(fresh.clone(), false);
        let children = idx.direct_promoted_children(&dir);
        assert_eq!(children.len(), 1);
        assert_eq!(String::from_utf16_lossy(&children[0]), "NEW.DAT");
    }
}

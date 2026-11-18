//! Overlay + tombstone virtual filesystem state machine governed by a
//! [`RadixTrie`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use holt_abi::MountMode;

use crate::memfs::{
    FsEntry, Key, ListedEntry, MemFs, VfsError, is_direct_child, is_strict_prefix, key_of,
};
use crate::path::CanonicalNtPath;
use crate::trie::RadixTrie;

/// Virtual filesystem engine enforcing [`RadixTrie`] mount policies with
/// Copy-on-Write delta promotion, tombstones, and opaque recreated directories.
#[derive(Debug, Clone)]
pub struct OverlayVfs {
    trie: RadixTrie,
    base: MemFs,
    delta: BTreeMap<Key, FsEntry>,
    tombstones: BTreeSet<Key>,
    opaque_dirs: BTreeSet<Key>,
    next_delta_id: u64,
}

impl OverlayVfs {
    pub fn new(trie: RadixTrie, base: MemFs) -> Self {
        Self {
            trie,
            base,
            delta: BTreeMap::new(),
            tombstones: BTreeSet::new(),
            opaque_dirs: BTreeSet::new(),
            next_delta_id: 1 << 48,
        }
    }

    pub fn trie(&self) -> &RadixTrie {
        &self.trie
    }

    pub fn base(&self) -> &MemFs {
        &self.base
    }

    pub fn delta_len(&self) -> usize {
        self.delta.len()
    }

    pub fn tombstone_len(&self) -> usize {
        self.tombstones.len()
    }

    fn alloc_delta_id(&mut self) -> u64 {
        let id = self.next_delta_id;
        self.next_delta_id += 1;
        id
    }

    fn is_base_hidden(&self, key: &[Vec<u16>]) -> bool {
        if self.tombstones.contains(key) {
            return true;
        }
        for depth in 3..key.len() {
            let ancestor = &key[..depth];
            if self.tombstones.contains(ancestor)
                || self.opaque_dirs.contains(ancestor)
                || matches!(self.delta.get(ancestor), Some(FsEntry::File { .. }))
            {
                return true;
            }
        }
        false
    }

    fn get_merged_unchecked(&self, key: &[Vec<u16>]) -> Option<&FsEntry> {
        let mode = self.trie.lookup_segments(key).mode;
        match mode {
            MountMode::Deny => None,
            MountMode::ReadOnly | MountMode::DirectRw => self.base.get_key(key),
            MountMode::OverlayCoW => {
                if let Some(d) = self.delta.get(key) {
                    return Some(d);
                }
                if self.is_base_hidden(key) {
                    return None;
                }
                self.base.get_key(key)
            }
        }
    }

    fn verify_parent_dir(&self, key: &[Vec<u16>]) -> Result<(), VfsError> {
        if key.len() <= 2 {
            return Err(VfsError::InvalidOperation);
        }
        let parent = &key[..key.len() - 1];
        if self.trie.lookup_segments(parent).mode == MountMode::Deny {
            return Err(VfsError::NotFound);
        }
        match self.get_merged_unchecked(parent) {
            Some(FsEntry::Dir { .. }) => Ok(()),
            Some(FsEntry::File { .. }) => Err(VfsError::NotADirectory),
            None => Err(VfsError::NotFound),
        }
    }

    fn promote_parent_dirs_in_delta(&mut self, key: &[Vec<u16>]) {
        for depth in 3..key.len() {
            let anc = key[..depth].to_vec();
            if self.trie.lookup_segments(&anc).mode != MountMode::OverlayCoW {
                continue;
            }
            if !self.delta.contains_key(&anc) {
                let display_name = self
                    .base
                    .get_key(&anc)
                    .map(|e| e.display_name().to_vec())
                    .unwrap_or_else(|| anc[depth - 1].clone());
                let id = self.alloc_delta_id();
                self.delta.insert(
                    anc,
                    FsEntry::Dir {
                        display_name,
                        file_id: id,
                    },
                );
            }
        }
    }

    /// Reads file contents under active mount policy.
    pub fn read_file(&self, path: &CanonicalNtPath) -> Result<&[u8], VfsError> {
        let key = key_of(path);
        if self.trie.lookup_segments(&key).mode == MountMode::Deny {
            return Err(VfsError::NotFound);
        }
        match self.get_merged_unchecked(&key) {
            Some(FsEntry::File { data, .. }) => Ok(data.as_slice()),
            Some(FsEntry::Dir { .. }) => Err(VfsError::IsADirectory),
            None => Err(VfsError::NotFound),
        }
    }

    /// Checks whether `path` exists in the merged view.
    pub fn exists(&self, path: &CanonicalNtPath) -> bool {
        self.get_merged_unchecked(&key_of(path)).is_some()
    }

    /// Creates a directory under active mount policy.
    pub fn create_dir(
        &mut self,
        path: &CanonicalNtPath,
        display_name: &[u16],
    ) -> Result<(), VfsError> {
        let key = key_of(path);
        match self.trie.lookup_segments(&key).mode {
            MountMode::Deny => Err(VfsError::NotFound),
            MountMode::ReadOnly => Err(VfsError::AccessDenied),
            MountMode::DirectRw => {
                self.verify_parent_dir(&key)?;
                self.base.create_dir(path, display_name)
            }
            MountMode::OverlayCoW => {
                self.verify_parent_dir(&key)?;
                if self.get_merged_unchecked(&key).is_some() {
                    return Err(VfsError::AlreadyExists);
                }
                self.promote_parent_dirs_in_delta(&key);
                let had_base_dir = matches!(self.base.get_key(&key), Some(FsEntry::Dir { .. }));
                let was_tombstoned = self.tombstones.remove(&key);
                if had_base_dir || was_tombstoned {
                    self.opaque_dirs.insert(key.clone());
                }
                let id = self.alloc_delta_id();
                self.delta.insert(
                    key,
                    FsEntry::Dir {
                        display_name: display_name.to_vec(),
                        file_id: id,
                    },
                );
                Ok(())
            }
        }
    }

    /// Creates or writes a file under active mount policy (promoting from Base on CoW).
    pub fn write_file(
        &mut self,
        path: &CanonicalNtPath,
        display_name: &[u16],
        data: &[u8],
        create_if_missing: bool,
        truncate: bool,
    ) -> Result<(), VfsError> {
        let key = key_of(path);
        match self.trie.lookup_segments(&key).mode {
            MountMode::Deny => Err(VfsError::NotFound),
            MountMode::ReadOnly => Err(VfsError::AccessDenied),
            MountMode::DirectRw => {
                self.verify_parent_dir(&key)?;
                self.base
                    .write_file(path, display_name, data, create_if_missing, truncate)
            }
            MountMode::OverlayCoW => {
                self.verify_parent_dir(&key)?;
                match self.get_merged_unchecked(&key) {
                    Some(FsEntry::Dir { .. }) => return Err(VfsError::IsADirectory),
                    None if !create_if_missing => return Err(VfsError::NotFound),
                    _ => {}
                }

                if !self.delta.contains_key(&key) {
                    let existing_base = if !truncate && !self.is_base_hidden(&key) {
                        match self.base.get_key(&key) {
                            Some(FsEntry::File {
                                data: bdata,
                                display_name: bname,
                                ..
                            }) => Some((bname.clone(), bdata.clone())),
                            _ => None,
                        }
                    } else {
                        None
                    };

                    self.promote_parent_dirs_in_delta(&key);
                    self.tombstones.remove(&key);
                    self.opaque_dirs.remove(&key);
                    let id = self.alloc_delta_id();
                    let (final_name, mut buf) =
                        existing_base.unwrap_or_else(|| (display_name.to_vec(), Vec::new()));
                    buf.extend_from_slice(data);
                    self.delta.insert(
                        key,
                        FsEntry::File {
                            display_name: final_name,
                            file_id: id,
                            data: buf,
                        },
                    );
                } else if let Some(FsEntry::File { data: existing, .. }) = self.delta.get_mut(&key)
                {
                    if truncate {
                        existing.clear();
                    }
                    existing.extend_from_slice(data);
                }
                Ok(())
            }
        }
    }

    /// Deletes a file or empty directory under active mount policy.
    pub fn delete(&mut self, path: &CanonicalNtPath) -> Result<(), VfsError> {
        let key = key_of(path);
        if key.len() <= 2 {
            return Err(VfsError::InvalidOperation);
        }
        match self.trie.lookup_segments(&key).mode {
            MountMode::Deny => Err(VfsError::NotFound),
            MountMode::ReadOnly => Err(VfsError::AccessDenied),
            MountMode::DirectRw => {
                if self.trie.has_descendant_rules(path) {
                    return Err(VfsError::CrossMountDenied);
                }
                self.base.delete(path)
            }
            MountMode::OverlayCoW => {
                let entry = self
                    .get_merged_unchecked(&key)
                    .cloned()
                    .ok_or(VfsError::NotFound)?;
                if entry.is_dir() {
                    if self.trie.has_descendant_rules(path) {
                        return Err(VfsError::CrossMountDenied);
                    }
                    if !self.list_dir_keys(&key).is_empty() {
                        return Err(VfsError::DirectoryNotEmpty);
                    }
                }
                self.delete_cow_key_unchecked(&key);
                Ok(())
            }
        }
    }

    fn delete_cow_key_unchecked(&mut self, key: &Key) {
        self.delta.remove(key);
        self.opaque_dirs.remove(key);
        self.delta.retain(|k, _| !is_strict_prefix(key, k));
        self.tombstones.retain(|k| !is_strict_prefix(key, k));
        self.opaque_dirs.retain(|k| !is_strict_prefix(key, k));

        let parent_hides = (3..key.len()).any(|d| {
            let anc = &key[..d];
            self.tombstones.contains(anc) || self.opaque_dirs.contains(anc)
        });
        if !parent_hides && self.base.get_key(key).is_some() {
            self.tombstones.insert(key.clone());
        }
    }

    /// Renames a file or directory, blocking cross-mount-boundary renames.
    pub fn rename(
        &mut self,
        src: &CanonicalNtPath,
        dst: &CanonicalNtPath,
        dst_display_name: &[u16],
        replace_if_exists: bool,
    ) -> Result<(), VfsError> {
        let src_key = key_of(src);
        let dst_key = key_of(dst);
        if src_key.len() <= 2 || dst_key.len() <= 2 {
            return Err(VfsError::InvalidOperation);
        }
        let src_res = self.trie.lookup_segments(&src_key);
        let dst_res = self.trie.lookup_segments(&dst_key);

        if src_res.mode == MountMode::Deny || dst_res.mode == MountMode::Deny {
            return Err(VfsError::NotFound);
        }
        if src_res.mode == MountMode::ReadOnly || dst_res.mode == MountMode::ReadOnly {
            return Err(VfsError::AccessDenied);
        }
        if src_res.rule_node != dst_res.rule_node || src_res.mode != dst_res.mode {
            return Err(VfsError::CrossMountDenied);
        }
        if self.trie.has_descendant_rules(src) || self.trie.has_descendant_rules(dst) {
            return Err(VfsError::CrossMountDenied);
        }

        match src_res.mode {
            MountMode::DirectRw => {
                self.verify_parent_dir(&dst_key)?;
                self.base
                    .rename(src, dst, dst_display_name, replace_if_exists)
            }
            MountMode::OverlayCoW => {
                let src_entry = self
                    .get_merged_unchecked(&src_key)
                    .cloned()
                    .ok_or(VfsError::NotFound)?;
                if src_key == dst_key {
                    return Ok(());
                }
                if src_entry.is_dir() && is_strict_prefix(&src_key, &dst_key) {
                    return Err(VfsError::InvalidOperation);
                }
                self.verify_parent_dir(&dst_key)?;

                if let Some(existing_dst) = self.get_merged_unchecked(&dst_key).cloned() {
                    if !replace_if_exists {
                        return Err(VfsError::AlreadyExists);
                    }
                    if existing_dst.is_dir() != src_entry.is_dir() {
                        return Err(if existing_dst.is_dir() {
                            VfsError::IsADirectory
                        } else {
                            VfsError::NotADirectory
                        });
                    }
                    if existing_dst.is_dir() && !self.list_dir_keys(&dst_key).is_empty() {
                        return Err(VfsError::DirectoryNotEmpty);
                    }
                }

                let mut subtree: Vec<(Key, FsEntry)> = Vec::new();
                self.collect_visible_subtree(&src_key, &mut subtree);

                self.delete_cow_key_unchecked(&dst_key);
                self.delete_cow_key_unchecked(&src_key);

                self.promote_parent_dirs_in_delta(&dst_key);
                for (old_k, entry) in subtree {
                    let mut new_k = dst_key.clone();
                    new_k.extend_from_slice(&old_k[src_key.len()..]);
                    let moved_entry = if old_k == src_key {
                        entry.with_display_name(dst_display_name.to_vec())
                    } else {
                        entry
                    };
                    self.tombstones.remove(&new_k);
                    if moved_entry.is_dir() {
                        self.opaque_dirs.insert(new_k.clone());
                    } else {
                        self.opaque_dirs.remove(&new_k);
                    }
                    self.delta.insert(new_k, moved_entry);
                }
                Ok(())
            }
            MountMode::Deny | MountMode::ReadOnly => unreachable!(),
        }
    }

    fn collect_visible_subtree(&self, root: &Key, out: &mut Vec<(Key, FsEntry)>) {
        if let Some(entry) = self.get_merged_unchecked(root) {
            out.push((root.clone(), entry.clone()));
            if entry.is_dir() {
                for child_key in self.list_dir_keys(root) {
                    self.collect_visible_subtree(&child_key, out);
                }
            }
        }
    }

    fn list_dir_keys(&self, dir_key: &Key) -> Vec<Key> {
        let mut keys: BTreeSet<Key> = BTreeSet::new();
        let dir_opaque = self.opaque_dirs.contains(dir_key) || self.is_base_hidden(dir_key);
        if !dir_opaque {
            for k in self.base.entries.keys() {
                if is_direct_child(dir_key, k)
                    && !self.tombstones.contains(k)
                    && self.trie.lookup_segments(k).mode != MountMode::Deny
                {
                    keys.insert(k.clone());
                }
            }
        }
        for k in self.delta.keys() {
            if is_direct_child(dir_key, k) && self.trie.lookup_segments(k).mode != MountMode::Deny {
                keys.insert(k.clone());
            }
        }
        keys.into_iter().collect()
    }

    /// Enumerates visible directory entries, merging Base + Delta while
    /// suppressing tombstones, opaque-hidden entries, and `Deny` mounts.
    pub fn list_dir(&self, dir: &CanonicalNtPath) -> Result<Vec<ListedEntry>, VfsError> {
        let dir_key = key_of(dir);
        if self.trie.lookup_segments(&dir_key).mode == MountMode::Deny {
            return Err(VfsError::NotFound);
        }
        match self.get_merged_unchecked(&dir_key) {
            Some(FsEntry::Dir { .. }) => {}
            Some(FsEntry::File { .. }) => return Err(VfsError::NotADirectory),
            None => return Err(VfsError::NotFound),
        }

        let child_keys = self.list_dir_keys(&dir_key);
        let mut out = Vec::with_capacity(child_keys.len());
        for ck in child_keys {
            if let Some(entry) = self.get_merged_unchecked(&ck) {
                out.push(ListedEntry {
                    canonical_name: ck.last().unwrap().clone(),
                    display_name: entry.display_name().to_vec(),
                    is_dir: entry.is_dir(),
                    size: entry.size(),
                    file_id: entry.file_id(),
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trie::RadixTrieBuilder;
    use holt_abi::POLICY_NODE_FLAG_MOUNT_ROOT;

    fn p(s: &str) -> CanonicalNtPath {
        CanonicalNtPath::parse_str(s).unwrap()
    }

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn cow_delete_recreate_directory_stays_opaque() {
        let mut base = MemFs::new();
        base.create_dir_all(&p(r"\Device\HarddiskVolume3\App\Sub"))
            .unwrap();
        base.write_file(
            &p(r"\Device\HarddiskVolume3\App\Sub\old.txt"),
            &u16s("old.txt"),
            b"host-secret",
            true,
            true,
        )
        .unwrap();

        let mut b = RadixTrieBuilder::new(MountMode::Deny);
        b.insert(
            &p(r"\Device\HarddiskVolume3\App"),
            MountMode::OverlayCoW,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        let mut vfs = OverlayVfs::new(b.build().unwrap(), base);

        vfs.delete(&p(r"\Device\HarddiskVolume3\App\Sub\old.txt"))
            .unwrap();
        vfs.delete(&p(r"\Device\HarddiskVolume3\App\Sub")).unwrap();
        vfs.create_dir(&p(r"\Device\HarddiskVolume3\App\Sub"), &u16s("Sub"))
            .unwrap();

        assert_eq!(
            vfs.read_file(&p(r"\Device\HarddiskVolume3\App\Sub\old.txt"))
                .unwrap_err(),
            VfsError::NotFound
        );
        assert!(
            vfs.list_dir(&p(r"\Device\HarddiskVolume3\App\Sub"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            vfs.base()
                .read_file(&p(r"\Device\HarddiskVolume3\App\Sub\old.txt"))
                .unwrap(),
            b"host-secret"
        );
    }

    #[test]
    fn cow_file_shadowing_renamed_base_dir_hides_base_children() {
        let mut base = MemFs::new();
        base.create_dir_all(&p(r"\Device\HarddiskVolume3\App\dir1"))
            .unwrap();
        base.write_file(
            &p(r"\Device\HarddiskVolume3\App\dir1\b.txt"),
            &u16s("b.txt"),
            b"base-child",
            true,
            true,
        )
        .unwrap();

        let mut b = RadixTrieBuilder::new(MountMode::Deny);
        b.insert(
            &p(r"\Device\HarddiskVolume3\App"),
            MountMode::OverlayCoW,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        let mut vfs = OverlayVfs::new(b.build().unwrap(), base);

        vfs.rename(
            &p(r"\Device\HarddiskVolume3\App\dir1"),
            &p(r"\Device\HarddiskVolume3\App\dir2"),
            &u16s("dir2"),
            false,
        )
        .unwrap();
        vfs.write_file(
            &p(r"\Device\HarddiskVolume3\App\dir1"),
            &u16s("dir1"),
            b"now-a-file",
            true,
            false,
        )
        .unwrap();

        assert_eq!(
            vfs.read_file(&p(r"\Device\HarddiskVolume3\App\dir1\b.txt"))
                .unwrap_err(),
            VfsError::NotFound
        );
        assert_eq!(
            vfs.delete(&p(r"\Device\HarddiskVolume3\App\dir1\b.txt"))
                .unwrap_err(),
            VfsError::NotFound
        );
        assert_eq!(
            vfs.read_file(&p(r"\Device\HarddiskVolume3\App\dir2\b.txt"))
                .unwrap(),
            b"base-child"
        );
    }

    #[test]
    fn enforces_deny_readonly_directrw_and_cross_mount_rename() {
        let mut base = MemFs::new();
        base.create_dir_all(&p(r"\Device\HarddiskVolume3\Root\Secret"))
            .unwrap();
        base.create_dir_all(&p(r"\Device\HarddiskVolume3\Root\Ro"))
            .unwrap();
        base.create_dir_all(&p(r"\Device\HarddiskVolume3\Root\Save"))
            .unwrap();
        base.create_dir_all(&p(r"\Device\HarddiskVolume3\Root\Cow"))
            .unwrap();
        base.write_file(
            &p(r"\Device\HarddiskVolume3\Root\Ro\a.txt"),
            &u16s("a.txt"),
            b"ro",
            true,
            true,
        )
        .unwrap();
        base.write_file(
            &p(r"\Device\HarddiskVolume3\Root\Cow\b.txt"),
            &u16s("b.txt"),
            b"cow",
            true,
            true,
        )
        .unwrap();

        let mut b = RadixTrieBuilder::new(MountMode::Deny);
        b.insert(
            &p(r"\Device\HarddiskVolume3\Root"),
            MountMode::ReadOnly,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        b.insert(
            &p(r"\Device\HarddiskVolume3\Root\Secret"),
            MountMode::Deny,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        b.insert(
            &p(r"\Device\HarddiskVolume3\Root\Save"),
            MountMode::DirectRw,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        b.insert(
            &p(r"\Device\HarddiskVolume3\Root\Cow"),
            MountMode::OverlayCoW,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        let mut vfs = OverlayVfs::new(b.build().unwrap(), base);

        let names: Vec<Vec<u16>> = vfs
            .list_dir(&p(r"\Device\HarddiskVolume3\Root"))
            .unwrap()
            .into_iter()
            .map(|e| e.canonical_name)
            .collect();
        assert!(!names.contains(&u16s("SECRET")));
        assert!(names.contains(&u16s("COW")));
        assert!(names.contains(&u16s("SAVE")));

        assert_eq!(
            vfs.write_file(
                &p(r"\Device\HarddiskVolume3\Root\Ro\a.txt"),
                &u16s("a.txt"),
                b"x",
                true,
                true
            )
            .unwrap_err(),
            VfsError::AccessDenied
        );
        vfs.write_file(
            &p(r"\Device\HarddiskVolume3\Root\Save\slot.sav"),
            &u16s("slot.sav"),
            b"ok",
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            vfs.base()
                .read_file(&p(r"\Device\HarddiskVolume3\Root\Save\slot.sav"))
                .unwrap(),
            b"ok"
        );
        assert_eq!(
            vfs.rename(
                &p(r"\Device\HarddiskVolume3\Root\Cow\b.txt"),
                &p(r"\Device\HarddiskVolume3\Root\Save\b.txt"),
                &u16s("b.txt"),
                true,
            )
            .unwrap_err(),
            VfsError::CrossMountDenied
        );
    }
}

//! In-memory NTFS-like reference filesystem keyed by canonical `$UpCase` paths.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::path::CanonicalNtPath;

/// Filesystem errors produced by [`crate::OverlayVfs`] and [`MemFs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    AccessDenied,
    AlreadyExists,
    IsADirectory,
    NotADirectory,
    DirectoryNotEmpty,
    CrossMountDenied,
    InvalidOperation,
}

/// Entry kind stored inside an in-memory filesystem layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsEntry {
    File {
        display_name: Vec<u16>,
        file_id: u64,
        data: Vec<u8>,
    },
    Dir {
        display_name: Vec<u16>,
        file_id: u64,
    },
}

impl FsEntry {
    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    pub fn display_name(&self) -> &[u16] {
        match self {
            Self::File { display_name, .. } | Self::Dir { display_name, .. } => display_name,
        }
    }

    pub fn file_id(&self) -> u64 {
        match self {
            Self::File { file_id, .. } | Self::Dir { file_id, .. } => *file_id,
        }
    }

    pub fn size(&self) -> u64 {
        match self {
            Self::File { data, .. } => data.len() as u64,
            Self::Dir { .. } => 0,
        }
    }

    pub(crate) fn with_display_name(&self, name: Vec<u16>) -> Self {
        match self {
            Self::File { file_id, data, .. } => Self::File {
                display_name: name,
                file_id: *file_id,
                data: data.clone(),
            },
            Self::Dir { file_id, .. } => Self::Dir {
                display_name: name,
                file_id: *file_id,
            },
        }
    }
}

/// Directory listing entry returned by [`crate::OverlayVfs::list_dir`] and [`MemFs::list_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedEntry {
    pub canonical_name: Vec<u16>,
    pub display_name: Vec<u16>,
    pub is_dir: bool,
    pub size: u64,
    pub file_id: u64,
}

pub(crate) type Key = Vec<Vec<u16>>;

pub(crate) fn key_of(path: &CanonicalNtPath) -> Key {
    path.all_segments().to_vec()
}

pub(crate) fn is_strict_prefix(prefix: &[Vec<u16>], candidate: &[Vec<u16>]) -> bool {
    prefix.len() < candidate.len() && prefix.iter().zip(candidate.iter()).all(|(a, b)| a == b)
}

pub(crate) fn is_direct_child(parent: &[Vec<u16>], candidate: &[Vec<u16>]) -> bool {
    candidate.len() == parent.len() + 1 && parent.iter().zip(candidate.iter()).all(|(a, b)| a == b)
}

/// Standalone in-memory NTFS-like filesystem keyed by canonical `$UpCase` paths.
///
/// Serves both as the Base volume backing [`crate::OverlayVfs`] and as an
/// independent reference oracle for stateful property tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemFs {
    pub(crate) entries: BTreeMap<Key, FsEntry>,
    next_id: u64,
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            next_id: 1,
        }
    }

    /// Ensures a device root directory (e.g. `\Device\HarddiskVolume3`) exists.
    pub fn mount_volume(&mut self, root: &CanonicalNtPath) {
        let root_key = root.all_segments()[..2].to_vec();
        if !self.entries.contains_key(&root_key) {
            let id = self.alloc_id();
            self.entries.insert(
                root_key,
                FsEntry::Dir {
                    display_name: root.device_name().to_vec(),
                    file_id: id,
                },
            );
        }
    }

    pub fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn get(&self, path: &CanonicalNtPath) -> Option<&FsEntry> {
        self.entries.get(&key_of(path))
    }

    pub(crate) fn get_key(&self, key: &[Vec<u16>]) -> Option<&FsEntry> {
        self.entries.get(key)
    }

    fn ensure_parent_dir(&self, key: &[Vec<u16>]) -> Result<(), VfsError> {
        if key.len() <= 2 {
            return Err(VfsError::InvalidOperation);
        }
        let parent = &key[..key.len() - 1];
        match self.entries.get(parent) {
            Some(FsEntry::Dir { .. }) => Ok(()),
            Some(FsEntry::File { .. }) => Err(VfsError::NotADirectory),
            None => Err(VfsError::NotFound),
        }
    }

    pub fn create_dir(
        &mut self,
        path: &CanonicalNtPath,
        display_name: &[u16],
    ) -> Result<(), VfsError> {
        let key = key_of(path);
        self.ensure_parent_dir(&key)?;
        if self.entries.contains_key(&key) {
            return Err(VfsError::AlreadyExists);
        }
        let id = self.alloc_id();
        self.entries.insert(
            key,
            FsEntry::Dir {
                display_name: display_name.to_vec(),
                file_id: id,
            },
        );
        Ok(())
    }

    /// Recursively creates `path` and any missing parent directories.
    pub fn create_dir_all(&mut self, path: &CanonicalNtPath) -> Result<(), VfsError> {
        self.mount_volume(path);
        let segs = path.all_segments();
        for depth in 3..=segs.len() {
            let sub_key = segs[..depth].to_vec();
            match self.entries.get(&sub_key) {
                Some(FsEntry::Dir { .. }) => {}
                Some(FsEntry::File { .. }) => return Err(VfsError::NotADirectory),
                None => {
                    let id = self.alloc_id();
                    let name = segs[depth - 1].clone();
                    self.entries.insert(
                        sub_key,
                        FsEntry::Dir {
                            display_name: name,
                            file_id: id,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    pub fn write_file(
        &mut self,
        path: &CanonicalNtPath,
        display_name: &[u16],
        data: &[u8],
        create_if_missing: bool,
        truncate: bool,
    ) -> Result<(), VfsError> {
        let key = key_of(path);
        self.ensure_parent_dir(&key)?;
        match self.entries.get_mut(&key) {
            Some(FsEntry::Dir { .. }) => Err(VfsError::IsADirectory),
            Some(FsEntry::File { data: existing, .. }) => {
                if truncate {
                    existing.clear();
                }
                existing.extend_from_slice(data);
                Ok(())
            }
            None => {
                if !create_if_missing {
                    return Err(VfsError::NotFound);
                }
                let id = self.alloc_id();
                self.entries.insert(
                    key,
                    FsEntry::File {
                        display_name: display_name.to_vec(),
                        file_id: id,
                        data: data.to_vec(),
                    },
                );
                Ok(())
            }
        }
    }

    pub fn read_file(&self, path: &CanonicalNtPath) -> Result<&[u8], VfsError> {
        match self.entries.get(&key_of(path)) {
            Some(FsEntry::File { data, .. }) => Ok(data.as_slice()),
            Some(FsEntry::Dir { .. }) => Err(VfsError::IsADirectory),
            None => Err(VfsError::NotFound),
        }
    }

    pub fn delete(&mut self, path: &CanonicalNtPath) -> Result<(), VfsError> {
        let key = key_of(path);
        if key.len() <= 2 {
            return Err(VfsError::InvalidOperation);
        }
        match self.entries.get(&key) {
            None => return Err(VfsError::NotFound),
            Some(FsEntry::Dir { .. }) => {
                if self.entries.keys().any(|k| is_strict_prefix(&key, k)) {
                    return Err(VfsError::DirectoryNotEmpty);
                }
            }
            Some(FsEntry::File { .. }) => {}
        }
        self.entries.remove(&key);
        Ok(())
    }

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
        let src_entry = self
            .entries
            .get(&src_key)
            .cloned()
            .ok_or(VfsError::NotFound)?;
        if src_key == dst_key {
            return Ok(());
        }
        if src_entry.is_dir() && is_strict_prefix(&src_key, &dst_key) {
            return Err(VfsError::InvalidOperation);
        }
        self.ensure_parent_dir(&dst_key)?;

        if let Some(existing_dst) = self.entries.get(&dst_key) {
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
            if existing_dst.is_dir() && self.entries.keys().any(|k| is_strict_prefix(&dst_key, k)) {
                return Err(VfsError::DirectoryNotEmpty);
            }
            self.entries.remove(&dst_key);
        }

        let moved_keys: Vec<Key> = self
            .entries
            .keys()
            .filter(|k| *k == &src_key || is_strict_prefix(&src_key, k))
            .cloned()
            .collect();

        let mut moved: Vec<(Key, FsEntry)> = Vec::with_capacity(moved_keys.len());
        for old_k in moved_keys {
            let entry = self.entries.remove(&old_k).expect("key collected from map");
            let mut new_k = dst_key.clone();
            new_k.extend_from_slice(&old_k[src_key.len()..]);
            let new_entry = if old_k == src_key {
                entry.with_display_name(dst_display_name.to_vec())
            } else {
                entry
            };
            moved.push((new_k, new_entry));
        }

        for (k, v) in moved {
            self.entries.insert(k, v);
        }
        Ok(())
    }

    pub fn list_dir(&self, dir: &CanonicalNtPath) -> Result<Vec<ListedEntry>, VfsError> {
        let dir_key = key_of(dir);
        match self.entries.get(&dir_key) {
            Some(FsEntry::Dir { .. }) => {}
            Some(FsEntry::File { .. }) => return Err(VfsError::NotADirectory),
            None => return Err(VfsError::NotFound),
        }
        let mut out = Vec::new();
        for (k, entry) in &self.entries {
            if is_direct_child(&dir_key, k) {
                out.push(ListedEntry {
                    canonical_name: k.last().unwrap().clone(),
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

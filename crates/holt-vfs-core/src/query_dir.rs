//! Windows NT `IRP_MN_QUERY_DIRECTORY` buffer parser, merger, and
//! `ULONG`-aligned buffer packer.
//!
//! Supports:
//! - `FileBothDirectoryInformation` (94-byte header, 8-byte aligned entries)
//! - `FileIdFullDirectoryInformation` (80-byte header, 8-byte aligned entries)
//! - `FileNamesInformation` (12-byte header, 4-byte (`ULONG`) aligned entries)

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use holt_abi::MountMode;

use crate::path::CanonicalNtPath;
use crate::trie::RadixTrie;
use crate::upcase::{fold_utf16, nt_upcase_unit};

/// Supported `FILE_INFORMATION_CLASS` directory enumeration layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirInfoClass {
    FileFullDirectoryInformation,
    FileBothDirectoryInformation,
    FileIdBothDirectoryInformation,
    FileIdFullDirectoryInformation,
    FileNamesInformation,
}

impl DirInfoClass {
    /// Maps a Windows `FILE_INFORMATION_CLASS` integer to a supported [`DirInfoClass`].
    pub const fn from_nt_class(nt_class: u32) -> Option<Self> {
        match nt_class {
            2 => Some(Self::FileFullDirectoryInformation),
            3 => Some(Self::FileBothDirectoryInformation),
            12 => Some(Self::FileNamesInformation),
            37 => Some(Self::FileIdBothDirectoryInformation),
            38 => Some(Self::FileIdFullDirectoryInformation),
            _ => None,
        }
    }

    /// Fixed byte size before the trailing UTF-16LE `FileName` array.
    pub const fn header_size(self) -> usize {
        match self {
            Self::FileFullDirectoryInformation => 68,
            Self::FileBothDirectoryInformation => 94,
            Self::FileIdBothDirectoryInformation => 104,
            Self::FileIdFullDirectoryInformation => 80,
            Self::FileNamesInformation => 12,
        }
    }

    /// Entry alignment required by Windows `ntfs.sys` (`ULONG` = 4 for
    /// `FileNamesInformation`, `ULONGLONG` = 8 for structs containing `LARGE_INTEGER`).
    pub const fn entry_align(self) -> usize {
        match self {
            Self::FileFullDirectoryInformation
            | Self::FileBothDirectoryInformation
            | Self::FileIdBothDirectoryInformation
            | Self::FileIdFullDirectoryInformation => 8,
            Self::FileNamesInformation => 4,
        }
    }
}

/// Errors encountered while parsing or packing `QueryDirectory` buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryDirError {
    BufferTooSmall,
    TruncatedEntry,
    InvalidNextEntryOffset,
    UnalignedNextEntryOffset,
    InvalidFileNameLength,
    InvalidShortNameLength,
    ArithmeticOverflow,
    TooManyEntries,
}

/// Maximum number of entries decoded from a single raw `QueryDirectory` buffer.
pub const MAX_DIR_ENTRIES: usize = 65_536;

/// Decoded directory entry common to the supported NT directory info classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub file_index: u32,
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub end_of_file: i64,
    pub allocation_size: i64,
    pub file_attributes: u32,
    pub ea_size: u32,
    pub file_id: i64,
    pub short_name: Vec<u16>,
    pub file_name: Vec<u16>,
}

impl DirEntry {
    /// Creates a minimal entry with the given UTF-16 filename, size, attributes, and ID.
    pub fn simple(
        file_name: Vec<u16>,
        end_of_file: i64,
        file_attributes: u32,
        file_id: i64,
    ) -> Self {
        Self {
            file_index: 0,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            change_time: 0,
            end_of_file,
            allocation_size: end_of_file,
            file_attributes,
            ea_size: 0,
            file_id,
            short_name: Vec::new(),
            file_name,
        }
    }

    /// Exact unpadded byte size of this entry when encoded in `class`.
    pub fn encoded_size(&self, class: DirInfoClass) -> Option<usize> {
        let name_bytes = self.file_name.len().checked_mul(2)?;
        if name_bytes > u32::MAX as usize {
            return None;
        }
        class.header_size().checked_add(name_bytes)
    }
}

/// Result of packing entries into a caller-supplied `QueryDirectory` output buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackResult {
    pub bytes_written: usize,
    pub entries_written: usize,
}

/// Parses a raw NT `QueryDirectory` buffer into owned [`DirEntry`] records.
pub fn parse_dir_buffer(class: DirInfoClass, buf: &[u8]) -> Result<Vec<DirEntry>, QueryDirError> {
    if buf.is_empty() {
        return Ok(Vec::new());
    }
    let hdr_size = class.header_size();
    let mut entries = Vec::new();
    let mut offset = 0usize;

    loop {
        if entries.len() >= MAX_DIR_ENTRIES {
            return Err(QueryDirError::TooManyEntries);
        }
        let rem = buf.get(offset..).ok_or(QueryDirError::TruncatedEntry)?;
        if rem.len() < hdr_size {
            return Err(QueryDirError::TruncatedEntry);
        }

        let next_offset = read_u32(rem, 0)? as usize;
        let file_index = read_u32(rem, 4)?;

        let entry = match class {
            DirInfoClass::FileFullDirectoryInformation => {
                let creation_time = read_i64(rem, 8)?;
                let last_access_time = read_i64(rem, 16)?;
                let last_write_time = read_i64(rem, 24)?;
                let change_time = read_i64(rem, 32)?;
                let end_of_file = read_i64(rem, 40)?;
                let allocation_size = read_i64(rem, 48)?;
                let file_attributes = read_u32(rem, 56)?;
                let name_len = read_u32(rem, 60)? as usize;
                let ea_size = read_u32(rem, 64)?;
                let file_name = decode_name(rem, 68, name_len)?;
                let entry_end = 68usize
                    .checked_add(name_len)
                    .ok_or(QueryDirError::ArithmeticOverflow)?;
                validate_next_offset(next_offset, entry_end, rem.len(), 4)?;
                DirEntry {
                    file_index,
                    creation_time,
                    last_access_time,
                    last_write_time,
                    change_time,
                    end_of_file,
                    allocation_size,
                    file_attributes,
                    ea_size,
                    file_id: 0,
                    short_name: Vec::new(),
                    file_name,
                }
            }
            DirInfoClass::FileIdBothDirectoryInformation => {
                let creation_time = read_i64(rem, 8)?;
                let last_access_time = read_i64(rem, 16)?;
                let last_write_time = read_i64(rem, 24)?;
                let change_time = read_i64(rem, 32)?;
                let end_of_file = read_i64(rem, 40)?;
                let allocation_size = read_i64(rem, 48)?;
                let file_attributes = read_u32(rem, 56)?;
                let name_len = read_u32(rem, 60)? as usize;
                let ea_size = read_u32(rem, 64)?;
                let short_len = rem[68] as usize;
                if short_len > 24 || (short_len & 1) != 0 {
                    return Err(QueryDirError::InvalidShortNameLength);
                }
                let short_name = decode_name(rem, 70, short_len)?;
                let file_id = read_i64(rem, 96)?;
                let file_name = decode_name(rem, 104, name_len)?;
                let entry_end = 104usize
                    .checked_add(name_len)
                    .ok_or(QueryDirError::ArithmeticOverflow)?;
                validate_next_offset(next_offset, entry_end, rem.len(), 4)?;
                DirEntry {
                    file_index,
                    creation_time,
                    last_access_time,
                    last_write_time,
                    change_time,
                    end_of_file,
                    allocation_size,
                    file_attributes,
                    ea_size,
                    file_id,
                    short_name,
                    file_name,
                }
            }
            DirInfoClass::FileNamesInformation => {
                let name_len = read_u32(rem, 8)? as usize;
                let file_name = decode_name(rem, 12, name_len)?;
                let entry_end = 12usize
                    .checked_add(name_len)
                    .ok_or(QueryDirError::ArithmeticOverflow)?;
                validate_next_offset(next_offset, entry_end, rem.len(), 4)?;
                DirEntry {
                    file_index,
                    creation_time: 0,
                    last_access_time: 0,
                    last_write_time: 0,
                    change_time: 0,
                    end_of_file: 0,
                    allocation_size: 0,
                    file_attributes: 0,
                    ea_size: 0,
                    file_id: 0,
                    short_name: Vec::new(),
                    file_name,
                }
            }
            DirInfoClass::FileIdFullDirectoryInformation => {
                let creation_time = read_i64(rem, 8)?;
                let last_access_time = read_i64(rem, 16)?;
                let last_write_time = read_i64(rem, 24)?;
                let change_time = read_i64(rem, 32)?;
                let end_of_file = read_i64(rem, 40)?;
                let allocation_size = read_i64(rem, 48)?;
                let file_attributes = read_u32(rem, 56)?;
                let name_len = read_u32(rem, 60)? as usize;
                let ea_size = read_u32(rem, 64)?;
                let file_id = read_i64(rem, 72)?;
                let file_name = decode_name(rem, 80, name_len)?;
                let entry_end = 80usize
                    .checked_add(name_len)
                    .ok_or(QueryDirError::ArithmeticOverflow)?;
                validate_next_offset(next_offset, entry_end, rem.len(), 4)?;
                DirEntry {
                    file_index,
                    creation_time,
                    last_access_time,
                    last_write_time,
                    change_time,
                    end_of_file,
                    allocation_size,
                    file_attributes,
                    ea_size,
                    file_id,
                    short_name: Vec::new(),
                    file_name,
                }
            }
            DirInfoClass::FileBothDirectoryInformation => {
                let creation_time = read_i64(rem, 8)?;
                let last_access_time = read_i64(rem, 16)?;
                let last_write_time = read_i64(rem, 24)?;
                let change_time = read_i64(rem, 32)?;
                let end_of_file = read_i64(rem, 40)?;
                let allocation_size = read_i64(rem, 48)?;
                let file_attributes = read_u32(rem, 56)?;
                let name_len = read_u32(rem, 60)? as usize;
                let ea_size = read_u32(rem, 64)?;
                let short_len = rem[68] as usize;
                if short_len > 24 || (short_len & 1) != 0 {
                    return Err(QueryDirError::InvalidShortNameLength);
                }
                let short_name = decode_name(rem, 70, short_len)?;
                let file_name = decode_name(rem, 94, name_len)?;
                let entry_end = 94usize
                    .checked_add(name_len)
                    .ok_or(QueryDirError::ArithmeticOverflow)?;
                validate_next_offset(next_offset, entry_end, rem.len(), 4)?;
                DirEntry {
                    file_index,
                    creation_time,
                    last_access_time,
                    last_write_time,
                    change_time,
                    end_of_file,
                    allocation_size,
                    file_attributes,
                    ea_size,
                    file_id: 0,
                    short_name,
                    file_name,
                }
            }
        };

        entries.push(entry);
        if next_offset == 0 {
            break;
        }
        offset = offset
            .checked_add(next_offset)
            .ok_or(QueryDirError::ArithmeticOverflow)?;
    }

    Ok(entries)
}

/// Packs as many entries as fit into `out` with `ULONG` / class alignment and
/// zeroed inter-entry padding. Sets `NextEntryOffset = 0` on the last entry.
pub fn pack_dir_buffer(
    class: DirInfoClass,
    entries: &[DirEntry],
    out: &mut [u8],
    return_single_entry: bool,
) -> Result<PackResult, QueryDirError> {
    if entries.is_empty() {
        return Ok(PackResult {
            bytes_written: 0,
            entries_written: 0,
        });
    }

    let align = class.entry_align();
    let mut offset = 0usize;
    let mut written = 0usize;
    let mut prev_entry_offset: Option<usize> = None;

    for entry in entries {
        let raw_size = entry
            .encoded_size(class)
            .ok_or(QueryDirError::ArithmeticOverflow)?;
        let entry_start = if let Some(prev_off) = prev_entry_offset {
            let aligned_start = align_up(offset, align).ok_or(QueryDirError::ArithmeticOverflow)?;
            if aligned_start
                .checked_add(raw_size)
                .ok_or(QueryDirError::ArithmeticOverflow)?
                > out.len()
            {
                break;
            }
            // Zero padding bytes between previous entry and this one.
            out[offset..aligned_start].fill(0);
            let delta = aligned_start - prev_off;
            let delta_u32 = u32::try_from(delta).map_err(|_| QueryDirError::ArithmeticOverflow)?;
            write_u32(out, prev_off, delta_u32);
            aligned_start
        } else {
            if raw_size > out.len() {
                return Err(QueryDirError::BufferTooSmall);
            }
            0
        };

        encode_single_entry(class, entry, &mut out[entry_start..entry_start + raw_size])?;
        prev_entry_offset = Some(entry_start);
        offset = entry_start + raw_size;
        written += 1;

        if return_single_entry {
            break;
        }
    }

    Ok(PackResult {
        bytes_written: offset,
        entries_written: written,
    })
}

/// Stateful merged directory view supporting paginated `QueryDirectory` calls.
#[derive(Debug, Clone)]
pub struct DirEnumCursor {
    merged: Vec<DirEntry>,
    index: usize,
}

impl DirEnumCursor {
    /// Builds a deduplicated, sorted directory view for `dir_path` by merging
    /// `base_entries` and `delta_entries`, hiding `tombstoned_names` (canonical
    /// `$UpCase` filenames) and any child whose trie resolution is `Deny`.
    pub fn build_merged(
        dir_path: &CanonicalNtPath,
        trie: &RadixTrie,
        base_entries: &[DirEntry],
        delta_entries: &[DirEntry],
        tombstoned_names: &[Vec<u16>],
        dir_is_opaque: bool,
        wildcard_pattern: Option<&[u16]>,
    ) -> Self {
        let mut by_key: BTreeMap<Vec<u16>, DirEntry> = BTreeMap::new();

        if !dir_is_opaque {
            for e in base_entries {
                let key = fold_utf16(&e.file_name);
                if tombstoned_names.iter().any(|t| t == &key) {
                    continue;
                }
                by_key.insert(key, e.clone());
            }
        }

        // Delta entries always override Base entries with the same `$UpCase` key.
        for e in delta_entries {
            let key = fold_utf16(&e.file_name);
            by_key.insert(key, e.clone());
        }

        let folded_pattern = wildcard_pattern.map(fold_utf16);
        let mut merged = Vec::with_capacity(by_key.len());

        for (key, entry) in by_key {
            // Preserve `.` and `..` synthetic entries; filter real children against `Deny`.
            let is_dot = key == [b'.' as u16] || key == [b'.' as u16, b'.' as u16];
            if !is_dot
                && let Ok(child_path) = dir_path.join_segment(&entry.file_name)
                && trie.lookup(&child_path).mode == MountMode::Deny
            {
                continue;
            }
            if let Some(pat) = &folded_pattern
                && !wildcard_match_folded(pat, &key)
            {
                continue;
            }
            merged.push(entry);
        }

        Self { merged, index: 0 }
    }

    /// Builds a deduplicated, sorted directory view using caller-supplied
    /// `is_base_hidden` and `is_denied` predicates (allowing zero-allocation
    /// Ring 0 filtering against a compiled `PolicyBlobView` + `BoxOverlayIndex`).
    pub fn build_with_filter(
        base_entries: &[DirEntry],
        delta_entries: &[DirEntry],
        wildcard_pattern: Option<&[u16]>,
        mut is_base_hidden: impl FnMut(&[u16]) -> bool,
        mut is_denied: impl FnMut(&[u16]) -> bool,
    ) -> Self {
        let mut by_key: BTreeMap<Vec<u16>, DirEntry> = BTreeMap::new();

        for e in base_entries {
            let key = fold_utf16(&e.file_name);
            let is_dot = key == [b'.' as u16] || key == [b'.' as u16, b'.' as u16];
            if !is_dot && is_base_hidden(&key) {
                continue;
            }
            by_key.insert(key, e.clone());
        }

        // Delta entries always override Base entries with the same `$UpCase` key.
        for e in delta_entries {
            let key = fold_utf16(&e.file_name);
            by_key.insert(key, e.clone());
        }

        let folded_pattern = wildcard_pattern.map(fold_utf16);
        let mut merged = Vec::with_capacity(by_key.len());

        for (key, entry) in by_key {
            let is_dot = key == [b'.' as u16] || key == [b'.' as u16, b'.' as u16];
            if !is_dot && is_denied(&entry.file_name) {
                continue;
            }
            if let Some(pat) = &folded_pattern
                && !wildcard_match_folded(pat, &key)
            {
                continue;
            }
            merged.push(entry);
        }

        Self { merged, index: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.merged.len().saturating_sub(self.index)
    }

    pub fn entries(&self) -> &[DirEntry] {
        &self.merged
    }

    /// Reads the next page of merged entries into `out`.
    pub fn next_page(
        &mut self,
        class: DirInfoClass,
        out: &mut [u8],
        restart_scan: bool,
        return_single_entry: bool,
    ) -> Result<PackResult, QueryDirError> {
        if restart_scan {
            self.index = 0;
        }
        let slice = &self.merged[self.index..];
        let res = pack_dir_buffer(class, slice, out, return_single_entry)?;
        self.index += res.entries_written;
        Ok(res)
    }
}

/// Case-insensitive NT wildcard matcher supporting `*`, `?`, and Win32 DOS
/// wildcard characters (`DOS_STAR = '<'`, `DOS_QM = '>'`, `DOS_DOT = '"'`).
fn wildcard_match_folded(pattern: &[u16], text: &[u16]) -> bool {
    const STAR: u16 = b'*' as u16;
    const QMARK: u16 = b'?' as u16;
    const DOS_STAR: u16 = b'<' as u16;
    const DOS_QM: u16 = b'>' as u16;
    const DOS_DOT: u16 = b'"' as u16;
    // Fast path for universal `*`, `*.*`, `<`, `<"<` patterns.
    if pattern.is_empty()
        || pattern == [STAR]
        || pattern == [DOS_STAR]
        || pattern == [STAR, b'.' as u16, STAR]
        || pattern == [DOS_STAR, DOS_DOT, DOS_STAR]
    {
        return true;
    }

    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < text.len() {
        if pi < pattern.len()
            && (pattern[pi] == QMARK
                || pattern[pi] == DOS_QM
                || (pattern[pi] == DOS_DOT && text[ti] == b'.' as u16)
                || nt_upcase_unit(pattern[pi]) == text[ti])
        {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && (pattern[pi] == STAR || pattern[pi] == DOS_STAR) {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && matches!(pattern[pi], STAR | DOS_STAR | DOS_DOT | DOS_QM) {
        pi += 1;
    }
    pi == pattern.len()
}

fn encode_single_entry(
    class: DirInfoClass,
    entry: &DirEntry,
    dst: &mut [u8],
) -> Result<(), QueryDirError> {
    dst.fill(0);
    let name_bytes = entry
        .file_name
        .len()
        .checked_mul(2)
        .ok_or(QueryDirError::ArithmeticOverflow)?;
    let name_len_u32 = u32::try_from(name_bytes).map_err(|_| QueryDirError::ArithmeticOverflow)?;

    // `NextEntryOffset` starts at 0 and is patched if a subsequent entry fits.
    write_u32(dst, 0, 0);
    write_u32(dst, 4, entry.file_index);

    match class {
        DirInfoClass::FileFullDirectoryInformation => {
            write_i64(dst, 8, entry.creation_time);
            write_i64(dst, 16, entry.last_access_time);
            write_i64(dst, 24, entry.last_write_time);
            write_i64(dst, 32, entry.change_time);
            write_i64(dst, 40, entry.end_of_file);
            write_i64(dst, 48, entry.allocation_size);
            write_u32(dst, 56, entry.file_attributes);
            write_u32(dst, 60, name_len_u32);
            write_u32(dst, 64, entry.ea_size);
            write_utf16le(&mut dst[68..68 + name_bytes], &entry.file_name);
        }
        DirInfoClass::FileIdBothDirectoryInformation => {
            write_i64(dst, 8, entry.creation_time);
            write_i64(dst, 16, entry.last_access_time);
            write_i64(dst, 24, entry.last_write_time);
            write_i64(dst, 32, entry.change_time);
            write_i64(dst, 40, entry.end_of_file);
            write_i64(dst, 48, entry.allocation_size);
            write_u32(dst, 56, entry.file_attributes);
            write_u32(dst, 60, name_len_u32);
            write_u32(dst, 64, entry.ea_size);
            let short_units = entry.short_name.len().min(12);
            dst[68] = (short_units * 2) as u8;
            dst[69] = 0;
            write_utf16le(
                &mut dst[70..70 + short_units * 2],
                &entry.short_name[..short_units],
            );
            write_i64(dst, 96, entry.file_id);
            write_utf16le(&mut dst[104..104 + name_bytes], &entry.file_name);
        }
        DirInfoClass::FileNamesInformation => {
            write_u32(dst, 8, name_len_u32);
            write_utf16le(&mut dst[12..12 + name_bytes], &entry.file_name);
        }
        DirInfoClass::FileIdFullDirectoryInformation => {
            write_i64(dst, 8, entry.creation_time);
            write_i64(dst, 16, entry.last_access_time);
            write_i64(dst, 24, entry.last_write_time);
            write_i64(dst, 32, entry.change_time);
            write_i64(dst, 40, entry.end_of_file);
            write_i64(dst, 48, entry.allocation_size);
            write_u32(dst, 56, entry.file_attributes);
            write_u32(dst, 60, name_len_u32);
            write_u32(dst, 64, entry.ea_size);
            write_u32(dst, 68, 0);
            write_i64(dst, 72, entry.file_id);
            write_utf16le(&mut dst[80..80 + name_bytes], &entry.file_name);
        }
        DirInfoClass::FileBothDirectoryInformation => {
            write_i64(dst, 8, entry.creation_time);
            write_i64(dst, 16, entry.last_access_time);
            write_i64(dst, 24, entry.last_write_time);
            write_i64(dst, 32, entry.change_time);
            write_i64(dst, 40, entry.end_of_file);
            write_i64(dst, 48, entry.allocation_size);
            write_u32(dst, 56, entry.file_attributes);
            write_u32(dst, 60, name_len_u32);
            write_u32(dst, 64, entry.ea_size);
            let short_units = entry.short_name.len().min(12);
            dst[68] = (short_units * 2) as u8;
            dst[69] = 0;
            write_utf16le(
                &mut dst[70..70 + short_units * 2],
                &entry.short_name[..short_units],
            );
            write_utf16le(&mut dst[94..94 + name_bytes], &entry.file_name);
        }
    }
    Ok(())
}

fn validate_next_offset(
    next_offset: usize,
    entry_end: usize,
    rem_len: usize,
    min_align: usize,
) -> Result<(), QueryDirError> {
    if next_offset == 0 {
        return Ok(());
    }
    if (next_offset & (min_align - 1)) != 0 {
        return Err(QueryDirError::UnalignedNextEntryOffset);
    }
    if next_offset < entry_end || next_offset >= rem_len {
        return Err(QueryDirError::InvalidNextEntryOffset);
    }
    Ok(())
}

fn decode_name(buf: &[u8], start: usize, byte_len: usize) -> Result<Vec<u16>, QueryDirError> {
    if (byte_len & 1) != 0 {
        return Err(QueryDirError::InvalidFileNameLength);
    }
    let end = start
        .checked_add(byte_len)
        .ok_or(QueryDirError::ArithmeticOverflow)?;
    let bytes = buf.get(start..end).ok_or(QueryDirError::TruncatedEntry)?;
    let mut out = Vec::with_capacity(byte_len / 2);
    for &chunk in bytes.as_chunks::<2>().0 {
        out.push(u16::from_le_bytes(chunk));
    }
    Ok(out)
}

const fn align_up(value: usize, align: usize) -> Option<usize> {
    match value.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, QueryDirError> {
    let slice = buf.get(off..off + 4).ok_or(QueryDirError::TruncatedEntry)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i64(buf: &[u8], off: usize) -> Result<i64, QueryDirError> {
    let slice = buf.get(off..off + 8).ok_or(QueryDirError::TruncatedEntry)?;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_i64(buf: &mut [u8], off: usize, val: i64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn write_utf16le(dst: &mut [u8], units: &[u16]) {
    for (chunk, &cu) in dst.as_chunks_mut::<2>().0.iter_mut().zip(units.iter()) {
        *chunk = cu.to_le_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trie::RadixTrieBuilder;
    use alloc::vec;
    use holt_abi::POLICY_NODE_FLAG_MOUNT_ROOT;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn roundtrip_all_three_info_classes_with_alignment() {
        let entries = vec![
            DirEntry::simple(u16s("a"), 10, 0x20, 100),
            DirEntry::simple(u16s("long_filename.txt"), 4096, 0x20, 200),
            DirEntry::simple(u16s("x.dat"), 0, 0x10, 300),
        ];

        for class in [
            DirInfoClass::FileFullDirectoryInformation,
            DirInfoClass::FileBothDirectoryInformation,
            DirInfoClass::FileIdBothDirectoryInformation,
            DirInfoClass::FileIdFullDirectoryInformation,
            DirInfoClass::FileNamesInformation,
        ] {
            let mut buf = vec![0xAAu8; 1024];
            let pack = pack_dir_buffer(class, &entries, &mut buf, false).unwrap();
            assert_eq!(pack.entries_written, 3);

            // Verify every `NextEntryOffset` is aligned to `ULONG` and class align.
            let mut off = 0usize;
            for idx in 0..3 {
                let next = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                if idx < 2 {
                    assert_eq!(next % 4, 0);
                    assert_eq!(next % class.entry_align(), 0);
                    off += next;
                } else {
                    assert_eq!(next, 0);
                }
            }

            let parsed = parse_dir_buffer(class, &buf[..pack.bytes_written]).unwrap();
            assert_eq!(parsed.len(), 3);
            assert_eq!(parsed[0].file_name, u16s("a"));
            assert_eq!(parsed[1].file_name, u16s("long_filename.txt"));
            assert_eq!(parsed[2].file_name, u16s("x.dat"));
            if class == DirInfoClass::FileIdFullDirectoryInformation {
                assert_eq!(parsed[1].file_id, 200);
            }
        }
    }

    #[test]
    fn cursor_merges_deduplicates_filters_deny_and_paginates() {
        let dir = CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice").unwrap();
        let mut b = RadixTrieBuilder::new(MountMode::OverlayCoW);
        b.insert(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice\.ssh").unwrap(),
            MountMode::Deny,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        let trie = b.build().unwrap();

        let base = vec![
            DirEntry::simple(u16s(".ssh"), 0, 0x10, 1),
            DirEntry::simple(u16s("Config.ini"), 12, 0x20, 2),
            DirEntry::simple(u16s("deleted.txt"), 5, 0x20, 3),
            DirEntry::simple(u16s("keep.txt"), 7, 0x20, 4),
        ];
        let delta = vec![
            DirEntry::simple(u16s("config.ini"), 99, 0x20, 999),
            DirEntry::simple(u16s("new.txt"), 42, 0x20, 1000),
        ];
        let tombstones = vec![fold_utf16(&u16s("DELETED.TXT"))];

        let mut cursor =
            DirEnumCursor::build_merged(&dir, &trie, &base, &delta, &tombstones, false, None);

        let mut collected = Vec::new();
        let mut page_buf = vec![0u8; 128]; // Small buffer forces multi-page pagination.
        loop {
            let res = cursor
                .next_page(
                    DirInfoClass::FileIdFullDirectoryInformation,
                    &mut page_buf,
                    false,
                    false,
                )
                .unwrap();
            if res.entries_written == 0 {
                break;
            }
            let page_entries = parse_dir_buffer(
                DirInfoClass::FileIdFullDirectoryInformation,
                &page_buf[..res.bytes_written],
            )
            .unwrap();
            collected.extend(page_entries);
        }

        let names: Vec<Vec<u16>> = collected.iter().map(|e| e.file_name.clone()).collect();
        assert_eq!(
            names,
            vec![u16s("config.ini"), u16s("keep.txt"), u16s("new.txt")]
        );
        // Delta version of config.ini won over Base version.
        assert_eq!(collected[0].end_of_file, 99);
        assert_eq!(collected[0].file_id, 999);
    }
}

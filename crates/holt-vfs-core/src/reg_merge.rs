//! Merged `#![no_std]` registry key/value enumeration and Windows NT
//! `KEY_*_INFORMATION` / `KEY_VALUE_*_INFORMATION` binary encoders.

use alloc::vec::Vec;

pub use crate::delta::{BoxOverlayIndex, RegValueTombstones};
use crate::reg::{RegDecision, classify_registry_path};
use crate::upcase::{nt_upcase_unit, try_fold_utf16};

pub const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;

const MACHINE_KEY_UPPER: &[u8] = b"\\REGISTRY\\MACHINE";
const APP_HIVE_KEY_UPPER: &[u8] = b"\\REGISTRY\\A";
const HOLTBOX_SEG_PREFIX: &[u8] = b"HOLTBOX_";
const HOLT_APP_SEG_PREFIX: &[u8] = b"HOLT_";
const NO_OFFSET: u32 = u32::MAX;

/// Decoded registry subkey record for merged key enumeration and query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegKeyEntry {
    pub name: Vec<u16>,
    pub last_write_time: i64,
    pub title_index: u32,
    pub class_name: Vec<u16>,
    pub subkeys: u32,
    pub max_name_len: u32,
    pub max_class_len: u32,
    pub values: u32,
    pub max_value_name_len: u32,
    pub max_value_data_len: u32,
}

impl RegKeyEntry {
    /// Creates a minimal subkey entry with the given UTF-16 name and timestamp.
    pub fn simple(name: Vec<u16>, last_write_time: i64) -> Self {
        Self {
            name,
            last_write_time,
            title_index: 0,
            class_name: Vec::new(),
            subkeys: 0,
            max_name_len: 0,
            max_class_len: 0,
            values: 0,
            max_value_name_len: 0,
            max_value_data_len: 0,
        }
    }
}

/// Decoded registry value record for merged value enumeration and query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegValueEntry {
    pub name: Vec<u16>,
    pub title_index: u32,
    pub value_type: u32,
    pub data: Vec<u8>,
}

/// Supported Windows NT `KEY_INFORMATION_CLASS` layouts.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyInfoClass {
    KeyBasicInformation = 0,
    KeyNodeInformation = 1,
    KeyFullInformation = 2,
    KeyNameInformation = 3,
    KeyCachedInformation = 4,
}

impl KeyInfoClass {
    pub const fn from_nt_class(nt_class: u32) -> Option<Self> {
        match nt_class {
            0 => Some(Self::KeyBasicInformation),
            1 => Some(Self::KeyNodeInformation),
            2 => Some(Self::KeyFullInformation),
            3 => Some(Self::KeyNameInformation),
            4 => Some(Self::KeyCachedInformation),
            _ => None,
        }
    }
}

/// Supported Windows NT `KEY_VALUE_INFORMATION_CLASS` layouts.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyValueInfoClass {
    KeyValueBasicInformation = 0,
    KeyValueFullInformation = 1,
    KeyValuePartialInformation = 2,
    KeyValueFullInformationAlign64 = 3,
    KeyValuePartialInformationAlign64 = 4,
}

impl KeyValueInfoClass {
    pub const fn from_nt_class(nt_class: u32) -> Option<Self> {
        match nt_class {
            0 => Some(Self::KeyValueBasicInformation),
            1 => Some(Self::KeyValueFullInformation),
            2 => Some(Self::KeyValuePartialInformation),
            3 => Some(Self::KeyValueFullInformationAlign64),
            4 => Some(Self::KeyValuePartialInformationAlign64),
            _ => None,
        }
    }
}

/// Error returned when an output buffer is smaller than the encoded NT struct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatBufferError {
    BufferTooSmall { required: u32 },
    BufferOverflow { written: u32, required: u32 },
    ArithmeticOverflow,
}

impl FormatBufferError {
    pub const fn nt_status(self) -> i32 {
        match self {
            Self::BufferTooSmall { .. } => STATUS_BUFFER_TOO_SMALL,
            Self::BufferOverflow { .. } => STATUS_BUFFER_OVERFLOW,
            Self::ArithmeticOverflow => STATUS_INVALID_PARAMETER,
        }
    }

    pub const fn required(self) -> u32 {
        match self {
            Self::BufferTooSmall { required } | Self::BufferOverflow { required, .. } => required,
            Self::ArithmeticOverflow => 0,
        }
    }
}

/// Merges `overlay_entries` and `host_entries` under `parent_logical_upper`.
///
/// Ignores host entries when `parent_logical_upper` is opaque or tombstoned,
/// excludes `DenyHostSecret` / private hive subkeys and hidden Base children,
/// deduplicates overlay-over-host with NT `$UpCase` equivalence, and sorts
/// canonically. Returns `false` on pool exhaustion.
pub fn merge_subkeys(
    overlay_entries: &[RegKeyEntry],
    host_entries: &[RegKeyEntry],
    parent_logical_upper: &[u16],
    reg_overlay: &BoxOverlayIndex,
    out: &mut Vec<RegKeyEntry>,
) -> bool {
    out.clear();
    let max_items = overlay_entries.len().saturating_add(host_entries.len());
    let mut items: Vec<(Vec<u16>, usize, RegKeyEntry)> = Vec::new();
    if items.try_reserve_exact(max_items).is_err() {
        return false;
    }

    let ignore_host = reg_overlay.is_opaque(parent_logical_upper)
        || reg_overlay.is_base_hidden(parent_logical_upper);
    let mut seq = 0usize;

    if !ignore_host {
        for entry in host_entries {
            let Some(folded) = try_fold_utf16(&entry.name) else {
                return false;
            };
            if is_subkey_denied_or_hidden(parent_logical_upper, &folded, true, reg_overlay) {
                continue;
            }
            let Some(cloned) = try_clone_key_entry(entry) else {
                return false;
            };
            items.push((folded, seq, cloned));
            seq += 1;
        }
    }

    seq = host_entries.len().max(seq);
    for entry in overlay_entries {
        let Some(folded) = try_fold_utf16(&entry.name) else {
            return false;
        };
        if is_subkey_denied_or_hidden(parent_logical_upper, &folded, false, reg_overlay) {
            continue;
        }
        let Some(cloned) = try_clone_key_entry(entry) else {
            return false;
        };
        items.push((folded, seq, cloned));
        seq += 1;
    }

    items.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    if out.try_reserve_exact(items.len()).is_err() {
        return false;
    }
    let mut iter = items.into_iter().peekable();
    while let Some((key, _seq, entry)) = iter.next() {
        if let Some((next_key, _, _)) = iter.peek()
            && *next_key == key
        {
            continue;
        }
        out.push(entry);
    }
    true
}

/// Merges `overlay_vals` and `host_vals` under `parent_logical_upper`.
///
/// Ignores host values when `parent_logical_upper` is opaque or tombstoned,
/// excludes value tombstones, overrides host with overlay on `$UpCase` name
/// collision, and sorts canonically. Returns `false` on pool exhaustion.
pub fn merge_values(
    overlay_vals: &[RegValueEntry],
    host_vals: &[RegValueEntry],
    parent_logical_upper: &[u16],
    reg_overlay: &BoxOverlayIndex,
    out: &mut Vec<RegValueEntry>,
) -> bool {
    out.clear();
    let max_items = overlay_vals.len().saturating_add(host_vals.len());
    let mut items: Vec<(Vec<u16>, usize, RegValueEntry)> = Vec::new();
    if items.try_reserve_exact(max_items).is_err() {
        return false;
    }

    let ignore_host = reg_overlay.is_opaque(parent_logical_upper)
        || reg_overlay.is_base_hidden(parent_logical_upper);
    let mut seq = 0usize;

    if !ignore_host {
        for entry in host_vals {
            let Some(folded) = try_fold_utf16(&entry.name) else {
                return false;
            };
            if reg_overlay.is_value_tombstoned(parent_logical_upper, &folded) {
                continue;
            }
            let Some(cloned) = try_clone_value_entry(entry) else {
                return false;
            };
            items.push((folded, seq, cloned));
            seq += 1;
        }
    }

    seq = host_vals.len().max(seq);
    for entry in overlay_vals {
        let Some(folded) = try_fold_utf16(&entry.name) else {
            return false;
        };
        let Some(cloned) = try_clone_value_entry(entry) else {
            return false;
        };
        items.push((folded, seq, cloned));
        seq += 1;
    }

    items.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    if out.try_reserve_exact(items.len()).is_err() {
        return false;
    }
    let mut iter = items.into_iter().peekable();
    while let Some((key, _seq, entry)) = iter.next() {
        if let Some((next_key, _, _)) = iter.peek()
            && *next_key == key
        {
            continue;
        }
        out.push(entry);
    }
    true
}

/// Encodes `entry` into `out_buf` according to `class`.
///
/// Returns `Ok(written)` on full fit, `Err(BufferTooSmall { required })` when
/// `out_buf` is smaller than the fixed header, or `Err(BufferOverflow { .. })`
/// after writing a truncated prefix when `out_buf` holds at least the fixed header.
pub fn format_key_info(
    class: KeyInfoClass,
    entry: &RegKeyEntry,
    out_buf: &mut [u8],
) -> Result<u32, FormatBufferError> {
    let name_bytes = entry
        .name
        .len()
        .checked_mul(2)
        .ok_or(FormatBufferError::ArithmeticOverflow)?;
    let class_bytes = entry
        .class_name
        .len()
        .checked_mul(2)
        .ok_or(FormatBufferError::ArithmeticOverflow)?;
    let name_len_u32 =
        u32::try_from(name_bytes).map_err(|_| FormatBufferError::ArithmeticOverflow)?;
    let class_len_u32 =
        u32::try_from(class_bytes).map_err(|_| FormatBufferError::ArithmeticOverflow)?;

    match class {
        KeyInfoClass::KeyBasicInformation => {
            const HDR: usize = 16;
            let required = checked_u32_sum(HDR, name_bytes)?;
            if out_buf.len() < HDR {
                return Err(FormatBufferError::BufferTooSmall { required });
            }
            write_i64(out_buf, 0, entry.last_write_time);
            write_u32(out_buf, 8, entry.title_index);
            write_u32(out_buf, 12, name_len_u32);
            finish_with_utf16(out_buf, HDR, &[&entry.name], required)
        }
        KeyInfoClass::KeyNodeInformation => {
            const HDR: usize = 24;
            let total = HDR
                .checked_add(name_bytes)
                .and_then(|n| n.checked_add(class_bytes))
                .ok_or(FormatBufferError::ArithmeticOverflow)?;
            let required =
                u32::try_from(total).map_err(|_| FormatBufferError::ArithmeticOverflow)?;
            if out_buf.len() < HDR {
                return Err(FormatBufferError::BufferTooSmall { required });
            }
            let class_offset = if class_bytes > 0 {
                u32::try_from(HDR + name_bytes)
                    .map_err(|_| FormatBufferError::ArithmeticOverflow)?
            } else {
                NO_OFFSET
            };
            write_i64(out_buf, 0, entry.last_write_time);
            write_u32(out_buf, 8, entry.title_index);
            write_u32(out_buf, 12, class_offset);
            write_u32(out_buf, 16, class_len_u32);
            write_u32(out_buf, 20, name_len_u32);
            finish_with_utf16(out_buf, HDR, &[&entry.name, &entry.class_name], required)
        }
        KeyInfoClass::KeyFullInformation => {
            const HDR: usize = 44;
            let required = checked_u32_sum(HDR, class_bytes)?;
            if out_buf.len() < HDR {
                return Err(FormatBufferError::BufferTooSmall { required });
            }
            let class_offset = if class_bytes > 0 {
                HDR as u32
            } else {
                NO_OFFSET
            };
            write_i64(out_buf, 0, entry.last_write_time);
            write_u32(out_buf, 8, entry.title_index);
            write_u32(out_buf, 12, class_offset);
            write_u32(out_buf, 16, class_len_u32);
            write_u32(out_buf, 20, entry.subkeys);
            write_u32(out_buf, 24, entry.max_name_len);
            write_u32(out_buf, 28, entry.max_class_len);
            write_u32(out_buf, 32, entry.values);
            write_u32(out_buf, 36, entry.max_value_name_len);
            write_u32(out_buf, 40, entry.max_value_data_len);
            finish_with_utf16(out_buf, HDR, &[&entry.class_name], required)
        }
        KeyInfoClass::KeyNameInformation => {
            const HDR: usize = 4;
            let required = checked_u32_sum(HDR, name_bytes)?;
            if out_buf.len() < HDR {
                return Err(FormatBufferError::BufferTooSmall { required });
            }
            write_u32(out_buf, 0, name_len_u32);
            finish_with_utf16(out_buf, HDR, &[&entry.name], required)
        }
        KeyInfoClass::KeyCachedInformation => {
            const SIZE: usize = 40;
            if out_buf.len() < SIZE {
                return Err(FormatBufferError::BufferTooSmall {
                    required: SIZE as u32,
                });
            }
            write_i64(out_buf, 0, entry.last_write_time);
            write_u32(out_buf, 8, entry.title_index);
            write_u32(out_buf, 12, entry.subkeys);
            write_u32(out_buf, 16, entry.max_name_len);
            write_u32(out_buf, 20, entry.values);
            write_u32(out_buf, 24, entry.max_value_name_len);
            write_u32(out_buf, 28, entry.max_value_data_len);
            write_u32(out_buf, 32, name_len_u32);
            out_buf[36..40].fill(0);
            Ok(SIZE as u32)
        }
    }
}

/// Encodes `entry` into `out_buf` according to `class`.
pub fn format_value_info(
    class: KeyValueInfoClass,
    entry: &RegValueEntry,
    out_buf: &mut [u8],
) -> Result<u32, FormatBufferError> {
    let name_bytes = entry
        .name
        .len()
        .checked_mul(2)
        .ok_or(FormatBufferError::ArithmeticOverflow)?;
    let name_len_u32 =
        u32::try_from(name_bytes).map_err(|_| FormatBufferError::ArithmeticOverflow)?;
    let data_len_u32 =
        u32::try_from(entry.data.len()).map_err(|_| FormatBufferError::ArithmeticOverflow)?;

    match class {
        KeyValueInfoClass::KeyValueBasicInformation => {
            const HDR: usize = 12;
            let required = checked_u32_sum(HDR, name_bytes)?;
            if out_buf.len() < HDR {
                return Err(FormatBufferError::BufferTooSmall { required });
            }
            write_u32(out_buf, 0, entry.title_index);
            write_u32(out_buf, 4, entry.value_type);
            write_u32(out_buf, 8, name_len_u32);
            finish_with_utf16(out_buf, HDR, &[&entry.name], required)
        }
        KeyValueInfoClass::KeyValueFullInformation
        | KeyValueInfoClass::KeyValueFullInformationAlign64 => {
            let align = if class == KeyValueInfoClass::KeyValueFullInformationAlign64 {
                8usize
            } else {
                4usize
            };
            format_value_full_info(
                entry,
                name_bytes,
                name_len_u32,
                data_len_u32,
                align,
                out_buf,
            )
        }
        KeyValueInfoClass::KeyValuePartialInformation => {
            const HDR: usize = 12;
            let required = checked_u32_sum(HDR, entry.data.len())?;
            if out_buf.len() < HDR {
                return Err(FormatBufferError::BufferTooSmall { required });
            }
            write_u32(out_buf, 0, entry.title_index);
            write_u32(out_buf, 4, entry.value_type);
            write_u32(out_buf, 8, data_len_u32);
            finish_with_bytes(out_buf, HDR, &entry.data, required)
        }
        KeyValueInfoClass::KeyValuePartialInformationAlign64 => {
            const HDR: usize = 8;
            let required = checked_u32_sum(HDR, entry.data.len())?;
            if out_buf.len() < HDR {
                return Err(FormatBufferError::BufferTooSmall { required });
            }
            write_u32(out_buf, 0, entry.value_type);
            write_u32(out_buf, 4, data_len_u32);
            finish_with_bytes(out_buf, HDR, &entry.data, required)
        }
    }
}

fn format_value_full_info(
    entry: &RegValueEntry,
    name_bytes: usize,
    name_len_u32: u32,
    data_len_u32: u32,
    data_align: usize,
    out_buf: &mut [u8],
) -> Result<u32, FormatBufferError> {
    const HDR: usize = 20;
    let name_end = HDR
        .checked_add(name_bytes)
        .ok_or(FormatBufferError::ArithmeticOverflow)?;
    let (data_off, total) = if entry.data.is_empty() {
        (0usize, name_end)
    } else {
        let off = align_up(name_end, data_align).ok_or(FormatBufferError::ArithmeticOverflow)?;
        let end = off
            .checked_add(entry.data.len())
            .ok_or(FormatBufferError::ArithmeticOverflow)?;
        (off, end)
    };
    let required = u32::try_from(total).map_err(|_| FormatBufferError::ArithmeticOverflow)?;
    if out_buf.len() < HDR {
        return Err(FormatBufferError::BufferTooSmall { required });
    }
    let data_off_u32 = if entry.data.is_empty() {
        0
    } else {
        u32::try_from(data_off).map_err(|_| FormatBufferError::ArithmeticOverflow)?
    };
    write_u32(out_buf, 0, entry.title_index);
    write_u32(out_buf, 4, entry.value_type);
    write_u32(out_buf, 8, data_off_u32);
    write_u32(out_buf, 12, data_len_u32);
    write_u32(out_buf, 16, name_len_u32);

    let mut pos = write_utf16_clamped(out_buf, HDR, &entry.name);
    if !entry.data.is_empty() && pos < out_buf.len() {
        let pad_end = data_off.min(out_buf.len());
        if pos < pad_end {
            out_buf[pos..pad_end].fill(0);
            pos = pad_end;
        }
        if pos == data_off && pos < out_buf.len() {
            let copy_len = entry.data.len().min(out_buf.len() - pos);
            out_buf[pos..pos + copy_len].copy_from_slice(&entry.data[..copy_len]);
            pos += copy_len;
        }
    }

    if out_buf.len() < total {
        Err(FormatBufferError::BufferOverflow {
            written: pos as u32,
            required,
        })
    } else {
        Ok(required)
    }
}

fn is_subkey_denied_or_hidden(
    parent_logical_upper: &[u16],
    child_upper: &[u16],
    from_host: bool,
    reg_overlay: &BoxOverlayIndex,
) -> bool {
    // Never expose private sandbox overlay hives during enumeration.
    if eq_ascii_u16(parent_logical_upper, MACHINE_KEY_UPPER)
        && starts_with_ascii_u16(child_upper, HOLTBOX_SEG_PREFIX)
    {
        return true;
    }
    if eq_ascii_u16(parent_logical_upper, APP_HIVE_KEY_UPPER)
        && starts_with_ascii_u16(child_upper, HOLT_APP_SEG_PREFIX)
    {
        return true;
    }
    if from_host && reg_overlay.is_base_child_hidden(parent_logical_upper, child_upper) {
        return true;
    }

    let Some(needed) = parent_logical_upper
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(child_upper.len()))
    else {
        return true;
    };
    let mut stack_buf = [0u16; 512];
    if needed <= stack_buf.len() {
        stack_buf[..parent_logical_upper.len()].copy_from_slice(parent_logical_upper);
        stack_buf[parent_logical_upper.len()] = b'\\' as u16;
        stack_buf[parent_logical_upper.len() + 1..needed].copy_from_slice(child_upper);
        return classify_registry_path(&stack_buf[..needed]) == RegDecision::DenyHostSecret;
    }

    let mut heap_buf = Vec::new();
    if heap_buf.try_reserve_exact(needed).is_err() {
        return true;
    }
    heap_buf.extend_from_slice(parent_logical_upper);
    heap_buf.push(b'\\' as u16);
    heap_buf.extend_from_slice(child_upper);
    classify_registry_path(&heap_buf) == RegDecision::DenyHostSecret
}

fn try_clone_key_entry(entry: &RegKeyEntry) -> Option<RegKeyEntry> {
    let mut name = Vec::new();
    name.try_reserve_exact(entry.name.len()).ok()?;
    name.extend_from_slice(&entry.name);

    let mut class_name = Vec::new();
    class_name.try_reserve_exact(entry.class_name.len()).ok()?;
    class_name.extend_from_slice(&entry.class_name);

    Some(RegKeyEntry {
        name,
        last_write_time: entry.last_write_time,
        title_index: entry.title_index,
        class_name,
        subkeys: entry.subkeys,
        max_name_len: entry.max_name_len,
        max_class_len: entry.max_class_len,
        values: entry.values,
        max_value_name_len: entry.max_value_name_len,
        max_value_data_len: entry.max_value_data_len,
    })
}

fn try_clone_value_entry(entry: &RegValueEntry) -> Option<RegValueEntry> {
    let mut name = Vec::new();
    name.try_reserve_exact(entry.name.len()).ok()?;
    name.extend_from_slice(&entry.name);

    let mut data = Vec::new();
    data.try_reserve_exact(entry.data.len()).ok()?;
    data.extend_from_slice(&entry.data);

    Some(RegValueEntry {
        name,
        title_index: entry.title_index,
        value_type: entry.value_type,
        data,
    })
}

fn checked_u32_sum(a: usize, b: usize) -> Result<u32, FormatBufferError> {
    let total = a
        .checked_add(b)
        .ok_or(FormatBufferError::ArithmeticOverflow)?;
    u32::try_from(total).map_err(|_| FormatBufferError::ArithmeticOverflow)
}

const fn align_up(value: usize, align: usize) -> Option<usize> {
    match value.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

fn write_utf16_clamped(dst: &mut [u8], mut off: usize, units: &[u16]) -> usize {
    for &cu in units {
        if off + 2 > dst.len() {
            if off < dst.len() {
                dst[off] = cu.to_le_bytes()[0];
                off += 1;
            }
            break;
        }
        dst[off..off + 2].copy_from_slice(&cu.to_le_bytes());
        off += 2;
    }
    off
}

fn finish_with_utf16(
    out_buf: &mut [u8],
    hdr: usize,
    slices: &[&[u16]],
    required: u32,
) -> Result<u32, FormatBufferError> {
    let mut pos = hdr;
    for s in slices {
        pos = write_utf16_clamped(out_buf, pos, s);
    }
    if out_buf.len() < required as usize {
        Err(FormatBufferError::BufferOverflow {
            written: pos as u32,
            required,
        })
    } else {
        Ok(required)
    }
}

fn finish_with_bytes(
    out_buf: &mut [u8],
    hdr: usize,
    data: &[u8],
    required: u32,
) -> Result<u32, FormatBufferError> {
    let avail = out_buf.len().saturating_sub(hdr);
    let copy_len = data.len().min(avail);
    out_buf[hdr..hdr + copy_len].copy_from_slice(&data[..copy_len]);
    let pos = hdr + copy_len;
    if out_buf.len() < required as usize {
        Err(FormatBufferError::BufferOverflow {
            written: pos as u32,
            required,
        })
    } else {
        Ok(required)
    }
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_i64(buf: &mut [u8], off: usize, val: i64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn eq_ascii_u16(units: &[u16], ascii: &[u8]) -> bool {
    units.len() == ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&cu, &b)| nt_upcase_unit(cu) == b as u16)
}

fn starts_with_ascii_u16(units: &[u16], ascii: &[u8]) -> bool {
    units.len() >= ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&cu, &b)| nt_upcase_unit(cu) == b as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn merges_subkeys_respecting_opaque_tombstones_and_deny_rules() {
        let parent = u16s(r"\REGISTRY\MACHINE\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION");
        let mut idx = BoxOverlayIndex::new();
        idx.mark_tombstone(u16s(
            r"\REGISTRY\MACHINE\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\GONE",
        ));

        let host = vec![
            RegKeyEntry::simple(u16s("Run"), 1),
            RegKeyEntry::simple(u16s("RunOnce"), 2),
            RegKeyEntry::simple(u16s("Gone"), 3),
            RegKeyEntry::simple(u16s("Explorer"), 10),
        ];
        let overlay = vec![
            RegKeyEntry::simple(u16s("explorer"), 99),
            RegKeyEntry::simple(u16s("AppNew"), 50),
            RegKeyEntry::simple(u16s("Run"), 77),
        ];

        let mut merged = Vec::new();
        assert!(merge_subkeys(&overlay, &host, &parent, &idx, &mut merged));
        let names: Vec<Vec<u16>> = merged.iter().map(|e| e.name.clone()).collect();
        assert_eq!(names, vec![u16s("AppNew"), u16s("explorer")]);
        assert_eq!(merged[1].last_write_time, 99);

        // An opaque parent ignores all remaining host subkeys.
        idx.mark_opaque(parent.clone());
        assert!(merge_subkeys(&overlay, &host, &parent, &idx, &mut merged));
        let opaque_names: Vec<Vec<u16>> = merged.iter().map(|e| e.name.clone()).collect();
        assert_eq!(opaque_names, vec![u16s("AppNew"), u16s("explorer")]);
    }

    #[test]
    fn hides_private_hive_roots_under_machine_and_app_hive_namespaces() {
        let idx = BoxOverlayIndex::new();
        let mut merged = Vec::new();
        let host = vec![
            RegKeyEntry::simple(u16s("HOLTBOX_AAA"), 1),
            RegKeyEntry::simple(u16s("Software"), 2),
        ];
        assert!(merge_subkeys(
            &[],
            &host,
            &u16s(r"\REGISTRY\MACHINE"),
            &idx,
            &mut merged
        ));
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, u16s("Software"));

        let app_host = vec![
            RegKeyEntry::simple(u16s("HOLT_BBB"), 1),
            RegKeyEntry::simple(u16s("Other"), 2),
        ];
        assert!(merge_subkeys(
            &[],
            &app_host,
            &u16s(r"\REGISTRY\A"),
            &idx,
            &mut merged
        ));
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, u16s("Other"));
    }

    #[test]
    fn merges_values_with_case_folded_override_and_tombstones() {
        let key = u16s(r"\REGISTRY\USER\S-1-5-21\SOFTWARE\GAME");
        let mut idx = BoxOverlayIndex::new();
        idx.mark_value_tombstone(key.clone(), u16s("DELETEDVAL"));

        let host = vec![
            RegValueEntry {
                name: u16s("DeletedVal"),
                title_index: 0,
                value_type: 4,
                data: vec![1, 0, 0, 0],
            },
            RegValueEntry {
                name: u16s("Volume"),
                title_index: 0,
                value_type: 4,
                data: vec![50, 0, 0, 0],
            },
            RegValueEntry {
                name: u16s("KeepHost"),
                title_index: 0,
                value_type: 1,
                data: vec![b'h', 0],
            },
        ];
        let overlay = vec![
            RegValueEntry {
                name: u16s("volume"),
                title_index: 0,
                value_type: 4,
                data: vec![99, 0, 0, 0],
            },
            RegValueEntry {
                name: u16s("Added"),
                title_index: 0,
                value_type: 4,
                data: vec![7, 0, 0, 0],
            },
        ];

        let mut merged = Vec::new();
        assert!(merge_values(&overlay, &host, &key, &idx, &mut merged));
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].name, u16s("Added"));
        assert_eq!(merged[1].name, u16s("KeepHost"));
        assert_eq!(merged[2].name, u16s("volume"));
        assert_eq!(merged[2].data, vec![99, 0, 0, 0]);
    }

    #[test]
    fn encodes_key_and_value_information_layouts_and_overflow_sizes() {
        let key_entry = RegKeyEntry {
            name: u16s("Abc"),
            last_write_time: 0x0102_0304_0506_0708,
            title_index: 7,
            class_name: u16s("Cls"),
            subkeys: 3,
            max_name_len: 12,
            max_class_len: 6,
            values: 5,
            max_value_name_len: 16,
            max_value_data_len: 64,
        };

        let mut tiny = [0u8; 8];
        let err =
            format_key_info(KeyInfoClass::KeyBasicInformation, &key_entry, &mut tiny).unwrap_err();
        assert_eq!(err, FormatBufferError::BufferTooSmall { required: 22 });
        assert_eq!(err.nt_status(), STATUS_BUFFER_TOO_SMALL);

        let mut partial = [0u8; 18];
        let err = format_key_info(KeyInfoClass::KeyBasicInformation, &key_entry, &mut partial)
            .unwrap_err();
        assert_eq!(
            err,
            FormatBufferError::BufferOverflow {
                written: 18,
                required: 22
            }
        );
        assert_eq!(err.nt_status(), STATUS_BUFFER_OVERFLOW);

        let mut full = [0u8; 64];
        let written =
            format_key_info(KeyInfoClass::KeyNodeInformation, &key_entry, &mut full).unwrap();
        assert_eq!(written, 36);
        assert_eq!(u32::from_le_bytes(full[12..16].try_into().unwrap()), 30);
        assert_eq!(u32::from_le_bytes(full[16..20].try_into().unwrap()), 6);
        assert_eq!(u32::from_le_bytes(full[20..24].try_into().unwrap()), 6);

        let written_full =
            format_key_info(KeyInfoClass::KeyFullInformation, &key_entry, &mut full).unwrap();
        assert_eq!(written_full, 50);
        assert_eq!(u32::from_le_bytes(full[20..24].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(full[32..36].try_into().unwrap()), 5);

        let written_name =
            format_key_info(KeyInfoClass::KeyNameInformation, &key_entry, &mut full).unwrap();
        assert_eq!(written_name, 10);
        assert_eq!(u32::from_le_bytes(full[0..4].try_into().unwrap()), 6);

        let val_entry = RegValueEntry {
            name: u16s("K"),
            title_index: 1,
            value_type: 4,
            data: vec![0xAA, 0xBB, 0xCC, 0xDD],
        };
        // `KeyValueFullInformation`: hdr(20) + name(2) = 22 -> align4 = 24 -> + data(4) = 28.
        let n4 = format_value_info(
            KeyValueInfoClass::KeyValueFullInformation,
            &val_entry,
            &mut full,
        )
        .unwrap();
        assert_eq!(n4, 28);
        assert_eq!(u32::from_le_bytes(full[8..12].try_into().unwrap()), 24);
        assert_eq!(&full[24..28], &[0xAA, 0xBB, 0xCC, 0xDD]);

        // `KeyValueFullInformationAlign64`: align8(22) = 24 -> 28; try 3-byte name -> 26 -> align8 = 32.
        let val_entry3 = RegValueEntry {
            name: u16s("Key"),
            title_index: 0,
            value_type: 4,
            data: vec![1, 2, 3, 4],
        };
        let n8 = format_value_info(
            KeyValueInfoClass::KeyValueFullInformationAlign64,
            &val_entry3,
            &mut full,
        )
        .unwrap();
        assert_eq!(n8, 36);
        assert_eq!(u32::from_le_bytes(full[8..12].try_into().unwrap()), 32);

        let np = format_value_info(
            KeyValueInfoClass::KeyValuePartialInformationAlign64,
            &val_entry3,
            &mut full,
        )
        .unwrap();
        assert_eq!(np, 12);
        assert_eq!(u32::from_le_bytes(full[0..4].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(full[4..8].try_into().unwrap()), 4);
        assert_eq!(&full[8..12], &[1, 2, 3, 4]);

        // `KeyCachedInformation` is always a fixed 40-byte struct with no inline Name bytes.
        let long_entry = RegKeyEntry {
            name: u16s("HoltTortureMerge_LongKeyName"),
            ..key_entry
        };
        let mut short_cached = [0u8; 39];
        assert_eq!(
            format_key_info(
                KeyInfoClass::KeyCachedInformation,
                &long_entry,
                &mut short_cached
            )
            .unwrap_err(),
            FormatBufferError::BufferTooSmall { required: 40 }
        );
        let mut exact_cached = [0xAAu8; 40];
        let n_cached = format_key_info(
            KeyInfoClass::KeyCachedInformation,
            &long_entry,
            &mut exact_cached,
        )
        .unwrap();
        assert_eq!(n_cached, 40);
        assert_eq!(
            u32::from_le_bytes(exact_cached[12..16].try_into().unwrap()),
            3
        );
        assert_eq!(
            u32::from_le_bytes(exact_cached[20..24].try_into().unwrap()),
            5
        );
        assert_eq!(
            u32::from_le_bytes(exact_cached[32..36].try_into().unwrap()),
            (long_entry.name.len() * 2) as u32
        );
        assert_eq!(&exact_cached[36..40], &[0, 0, 0, 0]);
    }
}

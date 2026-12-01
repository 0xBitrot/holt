//! Persistent CRC32-checked binary metadata journal (`META.LOG`) for surviving
//! sandbox overlay tombstones, opaque directories, promotions, and registry
//! value tombstones across broker/driver restarts and unclean shutdowns.

use alloc::vec::Vec;

use crate::delta::BoxOverlayIndex;

/// 4-byte magic header identifying a Holt metadata journal (`"HMLG"`).
pub const META_LOG_MAGIC: [u8; 4] = *b"HMLG";
/// Current on-disk binary format version.
pub const META_LOG_VERSION: u16 = 1;
/// Fixed header size in bytes: `magic(4) + version(2) + flags(2) + reserved(8)`.
pub const META_LOG_HEADER_SIZE: usize = 16;
/// Framing byte starting every journal record.
pub const META_RECORD_TAG: u8 = 0xA5;

const RECORD_HEADER_BYTES: usize = 6; // tag(1) + op(1) + payload_len(4)
const RECORD_TRAILER_BYTES: usize = 4; // crc32(4)
const PAYLOAD_HEADER_BYTES: usize = 9; // flags(1) + a_units(4) + b_units(4)
const MAX_META_PATH_UNITS: usize = 65_536;
const FLAG_IS_DIR: u8 = 0x01;
const FLAG_HAS_B: u8 = 0x02;

const CRC32_TABLE: [u32; 256] = make_crc32_table();

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Journal operation recorded in `<box_root>\META.LOG`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaOp {
    FsTombstoneAdd = 1,
    FsTombstoneRemove = 2,
    FsOpaqueAdd = 3,
    FsOpaqueRemove = 4,
    FsPromotedAdd = 5,
    FsPromotedRemove = 6,
    RegTombstoneAdd = 7,
    RegTombstoneRemove = 8,
    RegPromotedAdd = 9,
    RegPromotedRemove = 10,
    RegValueTombstoneAdd = 11,
    FsRename = 12,
    RegValueTombstoneRemove = 13,
    RegOpaqueAdd = 14,
    RegOpaqueRemove = 15,
    RegRename = 16,
}

impl MetaOp {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FsTombstoneAdd),
            2 => Some(Self::FsTombstoneRemove),
            3 => Some(Self::FsOpaqueAdd),
            4 => Some(Self::FsOpaqueRemove),
            5 => Some(Self::FsPromotedAdd),
            6 => Some(Self::FsPromotedRemove),
            7 => Some(Self::RegTombstoneAdd),
            8 => Some(Self::RegTombstoneRemove),
            9 => Some(Self::RegPromotedAdd),
            10 => Some(Self::RegPromotedRemove),
            11 => Some(Self::RegValueTombstoneAdd),
            12 => Some(Self::FsRename),
            13 => Some(Self::RegValueTombstoneRemove),
            14 => Some(Self::RegOpaqueAdd),
            15 => Some(Self::RegOpaqueRemove),
            16 => Some(Self::RegRename),
            _ => None,
        }
    }
}

/// Errors returned when validating the `META.LOG` file header or allocating
/// replay state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaLogError {
    InvalidHeader,
    UnsupportedVersion(u16),
    OutOfMemory,
}

/// Appends the 16-byte `META.LOG` file header to `out`, returning `false` on OOM.
pub fn encode_header(out: &mut Vec<u8>) -> bool {
    if out.try_reserve(META_LOG_HEADER_SIZE).is_err() {
        return false;
    }
    out.extend_from_slice(&META_LOG_MAGIC);
    out.extend_from_slice(&META_LOG_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    true
}

/// Appends a CRC32-checksummed journal record to `out`, returning `false` on
/// invalid length or OOM without mutating `out`.
pub fn encode_record(
    op: MetaOp,
    a: &[u16],
    b: Option<&[u16]>,
    is_dir: bool,
    out: &mut Vec<u8>,
) -> bool {
    if a.len() > MAX_META_PATH_UNITS {
        return false;
    }
    let b_slice = b.unwrap_or(&[]);
    if b_slice.len() > MAX_META_PATH_UNITS {
        return false;
    }
    let Some(a_bytes) = a.len().checked_mul(2) else {
        return false;
    };
    let Some(b_bytes) = b_slice.len().checked_mul(2) else {
        return false;
    };
    let Some(payload_len) = PAYLOAD_HEADER_BYTES
        .checked_add(a_bytes)
        .and_then(|n| n.checked_add(b_bytes))
    else {
        return false;
    };
    let Ok(payload_len_u32) = u32::try_from(payload_len) else {
        return false;
    };
    let Some(total_bytes) = RECORD_HEADER_BYTES
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(RECORD_TRAILER_BYTES))
    else {
        return false;
    };
    if out.try_reserve(total_bytes).is_err() {
        return false;
    }

    let start = out.len();
    let flags = (u8::from(is_dir) * FLAG_IS_DIR) | (u8::from(b.is_some()) * FLAG_HAS_B);

    out.push(META_RECORD_TAG);
    out.push(op as u8);
    out.extend_from_slice(&payload_len_u32.to_le_bytes());
    out.push(flags);
    out.extend_from_slice(&(a.len() as u32).to_le_bytes());
    out.extend_from_slice(&(b_slice.len() as u32).to_le_bytes());
    for &cu in a {
        out.extend_from_slice(&cu.to_le_bytes());
    }
    for &cu in b_slice {
        out.extend_from_slice(&cu.to_le_bytes());
    }

    let checksum = crc32(&out[start..]);
    out.extend_from_slice(&checksum.to_le_bytes());
    true
}

/// Replays valid committed records from `bytes` into `fs_overlay` and
/// `reg_overlay`.
///
/// Returns the byte offset of the end of the last valid CRC-verified record
/// (or `0` when `bytes` is empty). A truncated or corrupt tail stops replay
/// cleanly without discarding prior committed records.
pub fn replay_meta_log(
    bytes: &[u8],
    fs_overlay: &mut BoxOverlayIndex,
    reg_overlay: &mut BoxOverlayIndex,
) -> Result<usize, MetaLogError> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if bytes.len() < META_LOG_HEADER_SIZE {
        return Err(MetaLogError::InvalidHeader);
    }
    if bytes[0..4] != META_LOG_MAGIC {
        return Err(MetaLogError::InvalidHeader);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != META_LOG_VERSION {
        return Err(MetaLogError::UnsupportedVersion(version));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    let reserved = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    if flags != 0 || reserved != 0 {
        return Err(MetaLogError::InvalidHeader);
    }

    let mut offset = META_LOG_HEADER_SIZE;
    while offset < bytes.len() {
        let rem = &bytes[offset..];
        if rem.len() < RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES {
            break;
        }
        if rem[0] != META_RECORD_TAG {
            break;
        }
        let Some(op) = MetaOp::from_u8(rem[1]) else {
            break;
        };
        let payload_len = u32::from_le_bytes([rem[2], rem[3], rem[4], rem[5]]) as usize;
        if payload_len < PAYLOAD_HEADER_BYTES {
            break;
        }
        let Some(record_len) = RECORD_HEADER_BYTES
            .checked_add(payload_len)
            .and_then(|n| n.checked_add(RECORD_TRAILER_BYTES))
        else {
            break;
        };
        if rem.len() < record_len {
            break;
        }

        let crc_off = RECORD_HEADER_BYTES + payload_len;
        let expected_crc = u32::from_le_bytes([
            rem[crc_off],
            rem[crc_off + 1],
            rem[crc_off + 2],
            rem[crc_off + 3],
        ]);
        if crc32(&rem[..crc_off]) != expected_crc {
            break;
        }

        let payload = &rem[RECORD_HEADER_BYTES..crc_off];
        let Some(parsed) = parse_payload_slices(payload) else {
            break;
        };
        apply_record(
            op,
            parsed.is_dir,
            parsed.a_bytes,
            parsed.b_bytes,
            fs_overlay,
            reg_overlay,
        )?;
        offset += record_len;
    }

    Ok(offset)
}

/// Emits a deduplicated `META.LOG` snapshot representing the current state of
/// `fs_overlay` and `reg_overlay`, returning `None` on OOM.
pub fn compact_meta_log(
    fs_overlay: &BoxOverlayIndex,
    reg_overlay: &BoxOverlayIndex,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if !encode_header(&mut out) {
        return None;
    }

    for p in fs_overlay.tombstone_entries() {
        if !encode_record(MetaOp::FsTombstoneAdd, p, None, false, &mut out) {
            return None;
        }
    }
    for p in fs_overlay.opaque_entries() {
        if !encode_record(MetaOp::FsOpaqueAdd, p, None, true, &mut out) {
            return None;
        }
    }
    for p in fs_overlay.promoted_entries() {
        let is_dir = fs_overlay.is_opaque(p);
        if !encode_record(MetaOp::FsPromotedAdd, p, None, is_dir, &mut out) {
            return None;
        }
    }

    for p in reg_overlay.tombstone_entries() {
        if !encode_record(MetaOp::RegTombstoneAdd, p, None, true, &mut out) {
            return None;
        }
    }
    for p in reg_overlay.opaque_entries() {
        if !encode_record(MetaOp::RegOpaqueAdd, p, None, true, &mut out) {
            return None;
        }
    }
    for p in reg_overlay.promoted_entries() {
        if !encode_record(MetaOp::RegPromotedAdd, p, None, true, &mut out) {
            return None;
        }
    }
    for (k, v) in reg_overlay.value_tombstones().iter() {
        if !encode_record(MetaOp::RegValueTombstoneAdd, k, Some(v), false, &mut out) {
            return None;
        }
    }

    Some(out)
}

struct ParsedPayload<'a> {
    is_dir: bool,
    a_bytes: &'a [u8],
    b_bytes: Option<&'a [u8]>,
}

fn parse_payload_slices(payload: &[u8]) -> Option<ParsedPayload<'_>> {
    if payload.len() < PAYLOAD_HEADER_BYTES {
        return None;
    }
    let flags = payload[0];
    if (flags & !(FLAG_IS_DIR | FLAG_HAS_B)) != 0 {
        return None;
    }
    let is_dir = (flags & FLAG_IS_DIR) != 0;
    let has_b = (flags & FLAG_HAS_B) != 0;

    let a_units = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
    let b_units = u32::from_le_bytes([payload[5], payload[6], payload[7], payload[8]]) as usize;
    if a_units > MAX_META_PATH_UNITS || b_units > MAX_META_PATH_UNITS {
        return None;
    }
    if !has_b && b_units != 0 {
        return None;
    }

    let a_bytes_len = a_units.checked_mul(2)?;
    let b_bytes_len = b_units.checked_mul(2)?;
    let expected_len = PAYLOAD_HEADER_BYTES
        .checked_add(a_bytes_len)?
        .checked_add(b_bytes_len)?;
    if payload.len() != expected_len {
        return None;
    }

    let a_start = PAYLOAD_HEADER_BYTES;
    let b_start = a_start + a_bytes_len;
    let a_bytes = &payload[a_start..b_start];
    let b_bytes = has_b.then_some(&payload[b_start..expected_len]);
    Some(ParsedPayload {
        is_dir,
        a_bytes,
        b_bytes,
    })
}

fn decode_u16_le(bytes: &[u8]) -> Result<Vec<u16>, MetaLogError> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len() / 2)
        .map_err(|_| MetaLogError::OutOfMemory)?;
    for &chunk in bytes.as_chunks::<2>().0 {
        out.push(u16::from_le_bytes(chunk));
    }
    Ok(out)
}

fn apply_record(
    op: MetaOp,
    is_dir: bool,
    a_bytes: &[u8],
    b_bytes: Option<&[u8]>,
    fs_overlay: &mut BoxOverlayIndex,
    reg_overlay: &mut BoxOverlayIndex,
) -> Result<(), MetaLogError> {
    let a = decode_u16_le(a_bytes)?;
    let b = match b_bytes {
        Some(raw) => Some(decode_u16_le(raw)?),
        None => None,
    };

    match op {
        MetaOp::FsTombstoneAdd => fs_overlay.mark_tombstone(a),
        MetaOp::FsTombstoneRemove => fs_overlay.clear_tombstone(&a),
        MetaOp::FsOpaqueAdd => fs_overlay.mark_opaque(a),
        MetaOp::FsOpaqueRemove => fs_overlay.clear_opaque(&a),
        MetaOp::FsPromotedAdd => fs_overlay.mark_promoted(a, is_dir),
        MetaOp::FsPromotedRemove => fs_overlay.forget_promotion(&a),
        MetaOp::FsRename => {
            if let Some(dst) = b {
                fs_overlay.commit_rename(&a, dst, is_dir);
            }
        }
        MetaOp::RegTombstoneAdd => reg_overlay.mark_tombstone(a),
        MetaOp::RegTombstoneRemove => reg_overlay.clear_tombstone(&a),
        MetaOp::RegPromotedAdd => reg_overlay.mark_promoted(a, is_dir),
        MetaOp::RegPromotedRemove => reg_overlay.forget_promotion(&a),
        MetaOp::RegValueTombstoneAdd => {
            if let Some(val) = b {
                reg_overlay.mark_value_tombstone(a, val);
            }
        }
        MetaOp::RegValueTombstoneRemove => {
            if let Some(val) = b {
                reg_overlay.clear_value_tombstone(&a, &val);
            }
        }
        MetaOp::RegOpaqueAdd => reg_overlay.mark_opaque(a),
        MetaOp::RegOpaqueRemove => reg_overlay.clear_opaque(&a),
        MetaOp::RegRename => {
            if let Some(dst) = b {
                reg_overlay.commit_rename(&a, dst, is_dir);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn roundtrip_and_compaction_preserve_fs_and_reg_state() {
        let mut log = Vec::new();
        assert!(encode_header(&mut log));

        let fs_prom = u16s(r"\DEVICE\HARDDISKVOLUME3\DATA\NEW.DAT");
        let fs_del = u16s(r"\DEVICE\HARDDISKVOLUME3\DATA\OLD.DAT");
        let fs_dir = u16s(r"\DEVICE\HARDDISKVOLUME3\DATA\OPAQUE");
        let fs_ren_src = u16s(r"\DEVICE\HARDDISKVOLUME3\DATA\SRC");
        let fs_ren_dst = u16s(r"\DEVICE\HARDDISKVOLUME3\DATA\DST");

        let reg_key = u16s(r"\REGISTRY\MACHINE\SOFTWARE\HOLTTEST");
        let reg_tomb = u16s(r"\REGISTRY\MACHINE\SOFTWARE\HOLTTEST\GONE");
        let reg_val = u16s("SECRETVAL");

        assert!(encode_record(
            MetaOp::FsPromotedAdd,
            &fs_prom,
            None,
            false,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::FsTombstoneAdd,
            &fs_del,
            None,
            false,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::FsTombstoneAdd,
            &fs_dir,
            None,
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::FsPromotedAdd,
            &fs_dir,
            None,
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::FsPromotedAdd,
            &fs_ren_src,
            None,
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::FsRename,
            &fs_ren_src,
            Some(&fs_ren_dst),
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::RegPromotedAdd,
            &reg_key,
            None,
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::RegTombstoneAdd,
            &reg_tomb,
            None,
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::RegValueTombstoneAdd,
            &reg_key,
            Some(&reg_val),
            false,
            &mut log
        ));

        let mut fs = BoxOverlayIndex::new();
        let mut reg = BoxOverlayIndex::new();
        let valid_len = replay_meta_log(&log, &mut fs, &mut reg).unwrap();
        assert_eq!(valid_len, log.len());

        assert!(fs.is_promoted(&fs_prom));
        assert!(fs.is_base_hidden(&fs_del));
        assert!(fs.is_opaque(&fs_dir));
        assert!(fs.is_promoted(&fs_ren_dst));
        assert!(fs.is_base_hidden(&fs_ren_src));

        assert!(reg.is_promoted(&reg_key));
        assert!(reg.is_base_hidden(&reg_tomb));
        assert!(reg.is_value_tombstoned(&reg_key, &reg_val));

        let compacted = compact_meta_log(&fs, &reg).unwrap();
        assert!(compacted.len() < log.len());

        let mut fs2 = BoxOverlayIndex::new();
        let mut reg2 = BoxOverlayIndex::new();
        assert_eq!(
            replay_meta_log(&compacted, &mut fs2, &mut reg2).unwrap(),
            compacted.len()
        );
        assert!(fs2.is_promoted(&fs_prom));
        assert!(fs2.is_base_hidden(&fs_del));
        assert!(fs2.is_opaque(&fs_dir));
        assert!(fs2.is_promoted(&fs_ren_dst));
        assert!(fs2.is_base_hidden(&fs_ren_src));
        assert!(reg2.is_promoted(&reg_key));
        assert!(reg2.is_base_hidden(&reg_tomb));
        assert!(reg2.is_value_tombstoned(&reg_key, &reg_val));
    }

    #[test]
    fn replay_recovers_from_truncated_and_corrupt_tails() {
        let mut log = Vec::new();
        assert!(encode_header(&mut log));
        let k1 = u16s(r"\DEVICE\HARDDISKVOLUME3\FIRST");
        let k2 = u16s(r"\DEVICE\HARDDISKVOLUME3\SECOND");
        let v1 = u16s("VAL1");
        assert!(encode_record(
            MetaOp::FsTombstoneAdd,
            &k1,
            None,
            false,
            &mut log
        ));
        let after_first = log.len();
        assert!(encode_record(
            MetaOp::RegValueTombstoneAdd,
            &k2,
            Some(&v1),
            false,
            &mut log
        ));
        let after_second = log.len();
        assert!(encode_record(
            MetaOp::RegValueTombstoneRemove,
            &k2,
            Some(&v1),
            false,
            &mut log
        ));

        // Every truncation point inside the second record must preserve the first.
        for cut in (after_first + 1)..after_second {
            let mut fs = BoxOverlayIndex::new();
            let mut reg = BoxOverlayIndex::new();
            let valid = replay_meta_log(&log[..cut], &mut fs, &mut reg).unwrap();
            assert_eq!(valid, after_first, "truncation at {cut}");
            assert!(fs.is_base_hidden(&k1));
            assert!(!reg.is_value_tombstoned(&k2, &v1));
        }

        // Flipping a byte in the third record keeps records 1 and 2 intact.
        let mut corrupt = log.clone();
        corrupt[after_second + 7] ^= 0xFF;
        let mut fs = BoxOverlayIndex::new();
        let mut reg = BoxOverlayIndex::new();
        let valid = replay_meta_log(&corrupt, &mut fs, &mut reg).unwrap();
        assert_eq!(valid, after_second);
        assert!(fs.is_base_hidden(&k1));
        assert!(reg.is_value_tombstoned(&k2, &v1));

        // Empty file replays cleanly as 0 bytes; bad header fails explicitly.
        assert_eq!(replay_meta_log(&[], &mut fs, &mut reg).unwrap(), 0);
        assert_eq!(
            replay_meta_log(b"BAD!", &mut fs, &mut reg).unwrap_err(),
            MetaLogError::InvalidHeader
        );
        let mut bad_ver = log[..META_LOG_HEADER_SIZE].to_vec();
        bad_ver[4] = 99;
        assert_eq!(
            replay_meta_log(&bad_ver, &mut fs, &mut reg).unwrap_err(),
            MetaLogError::UnsupportedVersion(99)
        );
    }

    #[test]
    fn reg_rename_moves_promoted_subtree_across_replay_and_compaction() {
        let mut log = Vec::new();
        assert!(encode_header(&mut log));

        let old_root = u16s(r"\REGISTRY\MACHINE\SOFTWARE\APP\OLD");
        let old_sub = u16s(r"\REGISTRY\MACHINE\SOFTWARE\APP\OLD\SUB");
        let new_root = u16s(r"\REGISTRY\MACHINE\SOFTWARE\APP\NEW");
        let new_sub = u16s(r"\REGISTRY\MACHINE\SOFTWARE\APP\NEW\SUB");
        let val_root = u16s("ROOTVAL");
        let val_sub = u16s("SUBVAL");

        assert!(encode_record(
            MetaOp::RegPromotedAdd,
            &old_root,
            None,
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::RegPromotedAdd,
            &old_sub,
            None,
            true,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::RegValueTombstoneAdd,
            &old_root,
            Some(&val_root),
            false,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::RegValueTombstoneAdd,
            &old_sub,
            Some(&val_sub),
            false,
            &mut log
        ));
        assert!(encode_record(
            MetaOp::RegRename,
            &old_root,
            Some(&new_root),
            true,
            &mut log
        ));

        let mut fs = BoxOverlayIndex::new();
        let mut reg = BoxOverlayIndex::new();
        assert_eq!(replay_meta_log(&log, &mut fs, &mut reg).unwrap(), log.len());
        assert!(reg.is_promoted(&new_root));
        assert!(reg.is_promoted(&new_sub));
        assert!(!reg.is_promoted(&old_root));
        assert!(!reg.is_promoted(&old_sub));
        assert!(reg.is_base_hidden(&old_root));
        assert!(reg.is_base_hidden(&old_sub));
        assert!(reg.is_value_tombstoned(&new_root, &val_root));
        assert!(reg.is_value_tombstoned(&new_sub, &val_sub));
        assert!(!reg.is_value_tombstoned(&old_root, &val_root));
        assert!(!reg.is_value_tombstoned(&old_sub, &val_sub));

        let compacted = compact_meta_log(&fs, &reg).unwrap();
        let mut fs2 = BoxOverlayIndex::new();
        let mut reg2 = BoxOverlayIndex::new();
        assert_eq!(
            replay_meta_log(&compacted, &mut fs2, &mut reg2).unwrap(),
            compacted.len()
        );
        assert!(reg2.is_promoted(&new_root));
        assert!(reg2.is_promoted(&new_sub));
        assert!(reg2.is_base_hidden(&old_root));
        assert!(reg2.is_base_hidden(&old_sub));
        assert!(reg2.is_value_tombstoned(&new_root, &val_root));
        assert!(reg2.is_value_tombstoned(&new_sub, &val_sub));
        assert!(!reg2.is_value_tombstoned(&old_root, &val_root));
        assert!(!reg2.is_value_tombstoned(&old_sub, &val_sub));
    }
}

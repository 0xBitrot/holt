use std::collections::{BTreeMap, BTreeSet};

use holt_vfs_core::{
    BoxOverlayIndex, FormatBufferError, KeyInfoClass, KeyValueInfoClass, META_LOG_HEADER_SIZE,
    MetaOp, RegDecision, RegKeyEntry, RegValueEntry, classify_registry_path, compact_meta_log,
    encode_header, encode_record, fold_utf16, format_key_info, format_value_info, merge_subkeys,
    merge_values, replay_meta_log,
};
use proptest::prelude::*;

const FS_PATHS: &[&str] = &[
    r"\DEVICE\HARDDISKVOLUME3\APPDATA\A.TXT",
    r"\DEVICE\HARDDISKVOLUME3\APPDATA\SUB",
    r"\DEVICE\HARDDISKVOLUME3\APPDATA\SUB\B.TXT",
    r"\DEVICE\HARDDISKVOLUME3\APPDATA\SUB\DEEP\C.DAT",
    r"\DEVICE\HARDDISKVOLUME3\APPDATA\DEST",
    r"\DEVICE\HARDDISKVOLUME3\APPDATA\DEST\B.TXT",
];

const REG_KEYS: &[&str] = &[
    r"\REGISTRY\MACHINE\SOFTWARE\HOLTAPP",
    r"\REGISTRY\MACHINE\SOFTWARE\HOLTAPP\SUB1",
    r"\REGISTRY\MACHINE\SOFTWARE\HOLTAPP\SUB2",
    r"\REGISTRY\USER\S-1-5-21-100\SOFTWARE\GAME",
];

const REG_VALS: &[&str] = &["", "ALPHA", "BETA", "GAMMA", "SECRET"];

const SUBKEY_NAMES: &[&str] = &[
    "Alpha",
    "alpha",
    "Beta",
    "Run",
    "runonce",
    "HOLT_ABC",
    "HOLTBOX_XYZ",
    "Gamma",
];

const VAL_NAMES: &[&str] = &["", "Audio", "audio", "Video", "Secret", "Volume"];

fn u16s(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[derive(Debug, Clone)]
enum JournalOp {
    FsTombstoneAdd(usize),
    FsTombstoneRemove(usize),
    FsOpaqueAdd(usize),
    FsOpaqueRemove(usize),
    FsPromotedAdd(usize, bool),
    FsPromotedRemove(usize),
    FsRename(usize, usize, bool),
    RegTombstoneAdd(usize),
    RegTombstoneRemove(usize),
    RegPromotedAdd(usize),
    RegPromotedRemove(usize),
    RegValTombstoneAdd(usize, usize),
    RegValTombstoneRemove(usize, usize),
}

fn journal_op_strategy() -> impl Strategy<Value = JournalOp> {
    prop_oneof![
        (0..FS_PATHS.len()).prop_map(JournalOp::FsTombstoneAdd),
        (0..FS_PATHS.len()).prop_map(JournalOp::FsTombstoneRemove),
        (0..FS_PATHS.len()).prop_map(JournalOp::FsOpaqueAdd),
        (0..FS_PATHS.len()).prop_map(JournalOp::FsOpaqueRemove),
        (0..FS_PATHS.len(), any::<bool>()).prop_map(|(i, d)| JournalOp::FsPromotedAdd(i, d)),
        (0..FS_PATHS.len()).prop_map(JournalOp::FsPromotedRemove),
        (0..FS_PATHS.len(), 0..FS_PATHS.len(), any::<bool>())
            .prop_map(|(s, d, is_dir)| JournalOp::FsRename(s, d, is_dir)),
        (0..REG_KEYS.len()).prop_map(JournalOp::RegTombstoneAdd),
        (0..REG_KEYS.len()).prop_map(JournalOp::RegTombstoneRemove),
        (0..REG_KEYS.len()).prop_map(JournalOp::RegPromotedAdd),
        (0..REG_KEYS.len()).prop_map(JournalOp::RegPromotedRemove),
        (0..REG_KEYS.len(), 0..REG_VALS.len())
            .prop_map(|(k, v)| JournalOp::RegValTombstoneAdd(k, v)),
        (0..REG_KEYS.len(), 0..REG_VALS.len())
            .prop_map(|(k, v)| JournalOp::RegValTombstoneRemove(k, v)),
    ]
}

fn emit_journal_op(op: &JournalOp, out: &mut Vec<u8>) -> bool {
    match *op {
        JournalOp::FsTombstoneAdd(i) => {
            encode_record(MetaOp::FsTombstoneAdd, &u16s(FS_PATHS[i]), None, false, out)
        }
        JournalOp::FsTombstoneRemove(i) => encode_record(
            MetaOp::FsTombstoneRemove,
            &u16s(FS_PATHS[i]),
            None,
            false,
            out,
        ),
        JournalOp::FsOpaqueAdd(i) => {
            encode_record(MetaOp::FsOpaqueAdd, &u16s(FS_PATHS[i]), None, true, out)
        }
        JournalOp::FsOpaqueRemove(i) => {
            encode_record(MetaOp::FsOpaqueRemove, &u16s(FS_PATHS[i]), None, true, out)
        }
        JournalOp::FsPromotedAdd(i, is_dir) => {
            encode_record(MetaOp::FsPromotedAdd, &u16s(FS_PATHS[i]), None, is_dir, out)
        }
        JournalOp::FsPromotedRemove(i) => encode_record(
            MetaOp::FsPromotedRemove,
            &u16s(FS_PATHS[i]),
            None,
            false,
            out,
        ),
        JournalOp::FsRename(s, d, is_dir) => encode_record(
            MetaOp::FsRename,
            &u16s(FS_PATHS[s]),
            Some(&u16s(FS_PATHS[d])),
            is_dir,
            out,
        ),
        JournalOp::RegTombstoneAdd(k) => {
            encode_record(MetaOp::RegTombstoneAdd, &u16s(REG_KEYS[k]), None, true, out)
        }
        JournalOp::RegTombstoneRemove(k) => encode_record(
            MetaOp::RegTombstoneRemove,
            &u16s(REG_KEYS[k]),
            None,
            true,
            out,
        ),
        JournalOp::RegPromotedAdd(k) => {
            encode_record(MetaOp::RegPromotedAdd, &u16s(REG_KEYS[k]), None, true, out)
        }
        JournalOp::RegPromotedRemove(k) => encode_record(
            MetaOp::RegPromotedRemove,
            &u16s(REG_KEYS[k]),
            None,
            true,
            out,
        ),
        JournalOp::RegValTombstoneAdd(k, v) => encode_record(
            MetaOp::RegValueTombstoneAdd,
            &u16s(REG_KEYS[k]),
            Some(&u16s(REG_VALS[v])),
            false,
            out,
        ),
        JournalOp::RegValTombstoneRemove(k, v) => encode_record(
            MetaOp::RegValueTombstoneRemove,
            &u16s(REG_KEYS[k]),
            Some(&u16s(REG_VALS[v])),
            false,
            out,
        ),
    }
}

proptest! {
    #[test]
    fn meta_log_compaction_and_crash_truncation_invariants(
        ops in prop::collection::vec(journal_op_strategy(), 1..40),
        cut_seed in any::<usize>(),
        corrupt_idx_seed in any::<usize>(),
    ) {
        let mut log = Vec::new();
        prop_assert!(encode_header(&mut log));
        let mut boundaries = vec![META_LOG_HEADER_SIZE];
        for op in &ops {
            prop_assert!(emit_journal_op(op, &mut log));
            boundaries.push(log.len());
        }

        let mut fs = BoxOverlayIndex::new();
        let mut reg = BoxOverlayIndex::new();
        let full_valid = replay_meta_log(&log, &mut fs, &mut reg).unwrap();
        prop_assert_eq!(full_valid, log.len());

        // Compaction must preserve every observable FS and Reg overlay invariant.
        let compacted = compact_meta_log(&fs, &reg).unwrap();
        let mut fs_c = BoxOverlayIndex::new();
        let mut reg_c = BoxOverlayIndex::new();
        prop_assert_eq!(
            replay_meta_log(&compacted, &mut fs_c, &mut reg_c).unwrap(),
            compacted.len()
        );
        for p in FS_PATHS {
            let u = u16s(p);
            prop_assert_eq!(fs_c.is_promoted(&u), fs.is_promoted(&u));
            prop_assert_eq!(fs_c.is_base_hidden(&u), fs.is_base_hidden(&u));
            prop_assert_eq!(fs_c.is_opaque(&u), fs.is_opaque(&u));
        }
        for k in REG_KEYS {
            let ku = u16s(k);
            prop_assert_eq!(reg_c.is_promoted(&ku), reg.is_promoted(&ku));
            prop_assert_eq!(reg_c.is_base_hidden(&ku), reg.is_base_hidden(&ku));
            prop_assert_eq!(reg_c.is_opaque(&ku), reg.is_opaque(&ku));
            for v in REG_VALS {
                let vu = u16s(v);
                prop_assert_eq!(
                    reg_c.is_value_tombstoned(&ku, &vu),
                    reg.is_value_tombstoned(&ku, &vu)
                );
            }
        }

        // Crash truncation anywhere >= header must land cleanly on an exact record boundary.
        let cut = META_LOG_HEADER_SIZE + (cut_seed % (log.len() - META_LOG_HEADER_SIZE + 1));
        let mut fs_t = BoxOverlayIndex::new();
        let mut reg_t = BoxOverlayIndex::new();
        let valid_t = replay_meta_log(&log[..cut], &mut fs_t, &mut reg_t).unwrap();
        prop_assert!(valid_t <= cut);
        prop_assert!(boundaries.contains(&valid_t));

        // Corrupting a byte after the header stops replay at or before that byte.
        if log.len() > META_LOG_HEADER_SIZE {
            let corrupt_at = META_LOG_HEADER_SIZE
                + (corrupt_idx_seed % (log.len() - META_LOG_HEADER_SIZE));
            let mut corrupted = log.clone();
            corrupted[corrupt_at] ^= 0x5A;
            let mut fs_bad = BoxOverlayIndex::new();
            let mut reg_bad = BoxOverlayIndex::new();
            let valid_bad = replay_meta_log(&corrupted, &mut fs_bad, &mut reg_bad).unwrap();
            prop_assert!(valid_bad <= corrupt_at);
            prop_assert!(boundaries.contains(&valid_bad));
        }
    }

    #[test]
    fn reg_merge_dedup_deny_and_tombstone_invariants(
        host_key_specs in prop::collection::vec((0..SUBKEY_NAMES.len(), any::<i64>()), 0..12),
        ov_key_specs in prop::collection::vec((0..SUBKEY_NAMES.len(), any::<i64>()), 0..12),
        tomb_keys in prop::collection::vec(0..SUBKEY_NAMES.len(), 0..4),
        host_val_specs in prop::collection::vec((0..VAL_NAMES.len(), prop::collection::vec(any::<u8>(), 0..16)), 0..12),
        ov_val_specs in prop::collection::vec((0..VAL_NAMES.len(), prop::collection::vec(any::<u8>(), 0..16)), 0..12),
        tomb_vals in prop::collection::vec(0..VAL_NAMES.len(), 0..4),
        opaque_parent in any::<bool>(),
        buf_len in 0usize..128,
    ) {
        let parent = u16s(r"\REGISTRY\MACHINE\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION");
        let mut idx = BoxOverlayIndex::new();
        if opaque_parent {
            idx.mark_opaque(parent.clone());
        }
        let mut tomb_key_set = BTreeSet::new();
        for ki in tomb_keys {
            let folded = fold_utf16(&u16s(SUBKEY_NAMES[ki]));
            tomb_key_set.insert(folded.clone());
            let mut full = parent.clone();
            full.push(b'\\' as u16);
            full.extend_from_slice(&folded);
            idx.mark_tombstone(full);
        }
        let mut tomb_val_set = BTreeSet::new();
        for vi in tomb_vals {
            let folded = fold_utf16(&u16s(VAL_NAMES[vi]));
            tomb_val_set.insert(folded.clone());
            idx.mark_value_tombstone(parent.clone(), folded);
        }

        let host_keys: Vec<RegKeyEntry> = host_key_specs
            .iter()
            .map(|&(i, ts)| RegKeyEntry::simple(u16s(SUBKEY_NAMES[i]), ts))
            .collect();
        let ov_keys: Vec<RegKeyEntry> = ov_key_specs
            .iter()
            .map(|&(i, ts)| RegKeyEntry::simple(u16s(SUBKEY_NAMES[i]), ts))
            .collect();

        let mut merged_keys = Vec::new();
        prop_assert!(merge_subkeys(&ov_keys, &host_keys, &parent, &idx, &mut merged_keys));

        // Verify uniqueness, sort order, no DenyHostSecret, and overlay-over-host precedence.
        let mut expected_keys: BTreeMap<Vec<u16>, i64> = BTreeMap::new();
        if !opaque_parent {
            for k in &host_keys {
                let f = fold_utf16(&k.name);
                let mut full = parent.clone();
                full.push(b'\\' as u16);
                full.extend_from_slice(&f);
                if !tomb_key_set.contains(&f)
                    && classify_registry_path(&full) != RegDecision::DenyHostSecret
                {
                    expected_keys.insert(f, k.last_write_time);
                }
            }
        }
        for k in &ov_keys {
            let f = fold_utf16(&k.name);
            let mut full = parent.clone();
            full.push(b'\\' as u16);
            full.extend_from_slice(&f);
            if classify_registry_path(&full) != RegDecision::DenyHostSecret {
                expected_keys.insert(f, k.last_write_time);
            }
        }

        let actual_key_map: Vec<(Vec<u16>, i64)> = merged_keys
            .iter()
            .map(|k| (fold_utf16(&k.name), k.last_write_time))
            .collect();
        let expected_key_vec: Vec<(Vec<u16>, i64)> = expected_keys.into_iter().collect();
        prop_assert_eq!(actual_key_map, expected_key_vec);

        let host_vals: Vec<RegValueEntry> = host_val_specs
            .iter()
            .map(|(i, data)| RegValueEntry {
                name: u16s(VAL_NAMES[*i]),
                title_index: 0,
                value_type: 3,
                data: data.clone(),
            })
            .collect();
        let ov_vals: Vec<RegValueEntry> = ov_val_specs
            .iter()
            .map(|(i, data)| RegValueEntry {
                name: u16s(VAL_NAMES[*i]),
                title_index: 0,
                value_type: 3,
                data: data.clone(),
            })
            .collect();

        let mut merged_vals = Vec::new();
        prop_assert!(merge_values(&ov_vals, &host_vals, &parent, &idx, &mut merged_vals));

        let mut expected_vals: BTreeMap<Vec<u16>, Vec<u8>> = BTreeMap::new();
        if !opaque_parent {
            for v in &host_vals {
                let f = fold_utf16(&v.name);
                if !tomb_val_set.contains(&f) {
                    expected_vals.insert(f, v.data.clone());
                }
            }
        }
        for v in &ov_vals {
            expected_vals.insert(fold_utf16(&v.name), v.data.clone());
        }
        let actual_val_vec: Vec<(Vec<u16>, Vec<u8>)> = merged_vals
            .iter()
            .map(|v| (fold_utf16(&v.name), v.data.clone()))
            .collect();
        let expected_val_vec: Vec<(Vec<u16>, Vec<u8>)> = expected_vals.into_iter().collect();
        prop_assert_eq!(actual_val_vec, expected_val_vec);

        // Exercise binary formatters across all info classes and buffer lengths.
        let mut buf = vec![0u8; buf_len];
        for entry in merged_keys.iter().take(2) {
            for class_id in 0..=4 {
                let class = KeyInfoClass::from_nt_class(class_id).unwrap();
                match format_key_info(class, entry, &mut buf) {
                    Ok(written) => prop_assert!((written as usize) <= buf.len()),
                    Err(FormatBufferError::BufferOverflow { written, required }) => {
                        prop_assert!((written as usize) <= buf.len());
                        prop_assert!(required > written);
                    }
                    Err(FormatBufferError::BufferTooSmall { required }) => {
                        prop_assert!(required as usize > buf.len());
                    }
                    Err(FormatBufferError::ArithmeticOverflow) => unreachable!(),
                }
            }
        }
        for entry in merged_vals.iter().take(2) {
            for class_id in 0..=4 {
                let class = KeyValueInfoClass::from_nt_class(class_id).unwrap();
                match format_value_info(class, entry, &mut buf) {
                    Ok(written) => prop_assert!((written as usize) <= buf.len()),
                    Err(FormatBufferError::BufferOverflow { written, required }) => {
                        prop_assert!((written as usize) <= buf.len());
                        prop_assert!(required > written);
                    }
                    Err(FormatBufferError::BufferTooSmall { required }) => {
                        prop_assert!(required as usize > buf.len());
                    }
                    Err(FormatBufferError::ArithmeticOverflow) => unreachable!(),
                }
            }
        }
    }
}

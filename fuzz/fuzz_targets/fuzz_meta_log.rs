#![no_main]

use holt_vfs_core::{
    BoxOverlayIndex, MetaOp, compact_meta_log, encode_header, encode_record, replay_meta_log,
};
use libfuzzer_sys::fuzz_target;

fn to_u16s(raw: &[u8]) -> Vec<u16> {
    raw.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    // 1. Raw arbitrary/corrupt byte stream replay must never panic.
    let mut fs = BoxOverlayIndex::new();
    let mut reg = BoxOverlayIndex::new();
    if let Ok(valid_len) = replay_meta_log(data, &mut fs, &mut reg) {
        assert!(valid_len <= data.len());
        if let Some(compacted) = compact_meta_log(&fs, &reg) {
            let mut fs2 = BoxOverlayIndex::new();
            let mut reg2 = BoxOverlayIndex::new();
            let replay_len = replay_meta_log(&compacted, &mut fs2, &mut reg2)
                .expect("compacted meta log must replay cleanly");
            assert_eq!(replay_len, compacted.len());
            assert_eq!(fs2.tombstone_count(), fs.tombstone_count());
            assert_eq!(reg2.tombstone_count(), reg.tombstone_count());
            assert_eq!(reg2.value_tombstones().len(), reg.value_tombstones().len());
        }
    }

    // 2. Structured journal construction + arbitrary tail truncation.
    if data.len() < 4 {
        return;
    }
    let mut log = Vec::new();
    assert!(encode_header(&mut log));
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let op_byte = (data[pos] % 15) + 1;
        let is_dir = (data[pos + 1] & 1) != 0;
        let has_b = (data[pos + 1] & 2) != 0;
        let a_len = ((data[pos + 2] as usize) % 32) * 2;
        let b_len = if has_b {
            ((data[pos + 3] as usize) % 24) * 2
        } else {
            0
        };
        pos += 4;
        if pos + a_len + b_len > data.len() {
            break;
        }
        let a = to_u16s(&data[pos..pos + a_len]);
        pos += a_len;
        let b = has_b.then(|| to_u16s(&data[pos..pos + b_len]));
        pos += b_len;
        if let Some(op) = MetaOp::from_u8(op_byte) {
            let _ = encode_record(op, &a, b.as_deref(), is_dir, &mut log);
        }
    }

    let cut = (data[0] as usize)
        .checked_mul(7)
        .map_or(log.len(), |n| n % (log.len() + 1));
    let mut fs_t = BoxOverlayIndex::new();
    let mut reg_t = BoxOverlayIndex::new();
    let valid = replay_meta_log(&log[..cut], &mut fs_t, &mut reg_t)
        .expect("valid header with truncated record must succeed");
    assert!(valid <= cut);
});

#![no_main]

use holt_vfs_core::{BlockSource, SPARSE_BLOCK_BYTES, SparseBitmap};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    // Cap bitmap backing size to <= 1 GiB so libfuzzer never hits its RSS limit.
    let raw_size = u64::from_le_bytes(data[..8].try_into().unwrap());
    let file_size = raw_size % (1u64 << 30);
    let Some(mut bm) = SparseBitmap::new(file_size) else {
        return;
    };

    let mut segs = Vec::new();
    let mut ranges = Vec::new();
    let mut pos = 8usize;
    while pos + 9 <= data.len() {
        let kind = data[pos] % 4;
        let arg1 = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as u64;
        let arg2 = u32::from_le_bytes(data[pos + 5..pos + 9].try_into().unwrap());
        pos += 9;

        let off = arg1.saturating_mul(511) % (file_size.max(1) + 4 * SPARSE_BLOCK_BYTES);
        match kind {
            0 => {
                let len = arg2 % (8 * SPARSE_BLOCK_BYTES as u32);
                let _ = bm.unaligned_edge_blocks(off, len);
                let _ = bm.mark_range_dirty(off, len as u64);
            }
            1 => {
                let _ = bm.truncate(off);
            }
            2 => {
                let len = arg2 % (8 * SPARSE_BLOCK_BYTES as u32);
                if bm.plan_read_segments(off, len, &mut segs) {
                    let mut cursor = off;
                    let mut total = 0u64;
                    for seg in &segs {
                        assert_eq!(seg.file_offset, cursor);
                        if seg.source == BlockSource::Base {
                            assert!(
                                seg.file_offset + seg.len as u64 <= bm.base_size(),
                                "Base read segment must never exceed base_size"
                            );
                        }
                        cursor += seg.len as u64;
                        total += seg.len as u64;
                    }
                    assert_eq!(total, len as u64);
                }
            }
            _ => {
                assert!(bm.clean_block_ranges(&mut ranges));
                for &(start, len) in &ranges {
                    assert!(start + len <= bm.base_size());
                }
            }
        }
    }
});

//! `#![no_std]` sparse 64 KiB block-bitmap planner for large `OverlayCoW` NTFS
//! files, avoiding multi-gigabyte synchronous pre-copy in `PreCreate`.

use alloc::vec::Vec;

/// Granularity (64 KiB) of each CoW dirty bit in [`SparseBitmap`].
pub const SPARSE_BLOCK_BYTES: u64 = 64 * 1024;
/// Minimum Base file size (16 MiB) before sparse block-bitmap CoW activates.
pub const SPARSE_COW_THRESHOLD: u64 = 16 * 1024 * 1024;

/// Backing layer supplying a contiguous byte range during `PreRead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSource {
    Delta,
    Base,
    Zero,
}

/// Coalesced read segment emitted by [`SparseBitmap::plan_read_segments`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadSegment {
    pub file_offset: u64,
    pub len: u32,
    pub source: BlockSource,
}

/// Per-stream 64 KiB dirty-block bitmap tracking which Base blocks have been
/// promoted or overwritten in the sparse Delta file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseBitmap {
    base_size: u64,
    eof: u64,
    words: Vec<u64>,
}

impl SparseBitmap {
    /// Allocates a clean bitmap covering `file_size`, returning `None` on OOM.
    pub fn new(file_size: u64) -> Option<Self> {
        let block_count = file_size.div_ceil(SPARSE_BLOCK_BYTES);
        let word_count = usize::try_from(block_count.div_ceil(64)).ok()?;
        let mut words = Vec::new();
        words.try_reserve_exact(word_count).ok()?;
        words.resize(word_count, 0);
        Some(Self {
            base_size: file_size,
            eof: file_size,
            words,
        })
    }

    pub const fn base_size(&self) -> u64 {
        self.base_size
    }

    pub const fn eof(&self) -> u64 {
        self.eof
    }

    pub const fn block_count(&self) -> u64 {
        self.base_size.div_ceil(SPARSE_BLOCK_BYTES)
    }

    /// Returns `true` if `block_idx` has been materialized or overwritten in Delta.
    pub fn is_block_dirty(&self, block_idx: u64) -> bool {
        let word_idx = (block_idx / 64) as usize;
        let bit = (block_idx % 64) as u32;
        self.words
            .get(word_idx)
            .is_some_and(|w| (*w & (1u64 << bit)) != 0)
    }

    /// Marks `[offset..offset + len)` as dirty and extends `eof` if needed.
    /// Returns `false` on `u64` offset overflow.
    pub fn mark_range_dirty(&mut self, offset: u64, len: u64) -> bool {
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        if len == 0 {
            return true;
        }
        if end > self.eof {
            self.eof = end;
        }
        let covered_end = end.min(self.base_size);
        if offset >= covered_end {
            return true;
        }
        let start_blk = offset / SPARSE_BLOCK_BYTES;
        let end_blk = covered_end.div_ceil(SPARSE_BLOCK_BYTES);
        for blk in start_blk..end_blk {
            self.set_block_dirty(blk);
        }
        true
    }

    /// Raises `eof` to `new_eof` without touching dirty bits: bytes past
    /// `base_size` always read from Delta. Used for `FILE_WRITE_TO_END_OF_FILE`
    /// appends, whose real offset is only known once NTFS has placed them.
    pub fn extend_eof(&mut self, new_eof: u64) {
        if new_eof > self.eof {
            self.eof = new_eof;
        }
    }

    /// Returns the clean Base block index that would be partially cut by
    /// truncating to `new_eof` (needing pre-staging before NTFS shrinks Delta),
    /// without mutating the bitmap.
    pub fn truncate_tail_block(&self, new_eof: u64) -> Option<u64> {
        if new_eof >= self.eof {
            return None;
        }
        let tail_blk = new_eof / SPARSE_BLOCK_BYTES;
        let partial_tail = !new_eof.is_multiple_of(SPARSE_BLOCK_BYTES)
            && tail_blk < self.block_count()
            && !self.is_block_dirty(tail_blk);
        partial_tail.then_some(tail_blk)
    }

    /// Adjusts `eof` to `new_eof` on `FileEndOfFileInformation` resize.
    ///
    /// When shrinking into the middle of an unpromoted Base block, returns
    /// `Some(tail_block_idx)` so the driver stages `[0..new_eof % 64K)` from
    /// Base and zeroes `[new_eof % 64K..64K)` before setting Delta's EOF.
    /// Clamps `base_size` on shrink so later extensions never resurrect old Base data.
    pub fn truncate(&mut self, new_eof: u64) -> Option<u64> {
        if new_eof >= self.eof {
            self.eof = new_eof;
            return None;
        }
        let tail_blk = self.truncate_tail_block(new_eof);
        self.base_size = self.base_size.min(new_eof);
        self.eof = new_eof;
        tail_blk
    }

    /// Returns `(head_block, tail_block)` for any clean Base blocks partially
    /// covered by a write `[offset..offset + len)` that must be staged before
    /// NTFS writes into Delta.
    pub fn unaligned_edge_blocks(&self, offset: u64, len: u32) -> (Option<u64>, Option<u64>) {
        if len == 0 {
            return (None, None);
        }
        let Some(end) = offset.checked_add(len as u64) else {
            return (None, None);
        };
        let base_blocks = self.block_count();
        let head_blk = offset / SPARSE_BLOCK_BYTES;
        let tail_blk = (end - 1) / SPARSE_BLOCK_BYTES;

        let head = if !offset.is_multiple_of(SPARSE_BLOCK_BYTES)
            && head_blk < base_blocks
            && !self.is_block_dirty(head_blk)
        {
            Some(head_blk)
        } else {
            None
        };

        let tail = if !end.is_multiple_of(SPARSE_BLOCK_BYTES)
            && tail_blk < base_blocks
            && !self.is_block_dirty(tail_blk)
            && Some(tail_blk) != head
        {
            Some(tail_blk)
        } else {
            None
        };

        (head, tail)
    }

    /// Plans coalesced `Delta` / `Base` / `Zero` segments covering `[offset..offset + len)`
    /// into `out`, returning `false` on `u64` overflow or OOM.
    pub fn plan_read_segments(&self, offset: u64, len: u32, out: &mut Vec<ReadSegment>) -> bool {
        out.clear();
        if len == 0 {
            return true;
        }
        let Some(read_end) = offset.checked_add(len as u64) else {
            return false;
        };

        let in_eof_end = read_end.min(self.eof);
        let mut cur = offset;
        while cur < in_eof_end {
            let blk = cur / SPARSE_BLOCK_BYTES;
            let mut blk_end = (blk + 1).saturating_mul(SPARSE_BLOCK_BYTES).min(in_eof_end);
            // Clamp clean Base segments at `base_size` so extending EOF past a
            // partial final Base block reads the extension from Delta/zeroes.
            if cur < self.base_size && !self.is_block_dirty(blk) {
                blk_end = blk_end.min(self.base_size);
            }
            let seg_len = (blk_end - cur) as u32;
            let source = if cur >= self.base_size || self.is_block_dirty(blk) {
                BlockSource::Delta
            } else {
                BlockSource::Base
            };
            if !push_coalesced(out, cur, seg_len, source) {
                return false;
            }
            cur = blk_end;
        }

        if read_end > in_eof_end {
            let zero_start = offset.max(in_eof_end);
            let zero_len = (read_end - zero_start) as u32;
            if !push_coalesced(out, zero_start, zero_len, BlockSource::Zero) {
                return false;
            }
        }
        true
    }

    /// Appends coalesced `(file_offset, byte_len)` ranges for all remaining clean
    /// Base blocks in `[0..base_size)`, returning `false` on OOM.
    pub fn clean_block_ranges(&self, out: &mut Vec<(u64, u64)>) -> bool {
        out.clear();
        let total_blocks = self.block_count();
        let mut blk = 0u64;
        while blk < total_blocks {
            if self.is_block_dirty(blk) {
                blk += 1;
                continue;
            }
            let start_blk = blk;
            while blk < total_blocks && !self.is_block_dirty(blk) {
                blk += 1;
            }
            let start_off = start_blk * SPARSE_BLOCK_BYTES;
            let end_off = blk.saturating_mul(SPARSE_BLOCK_BYTES).min(self.base_size);
            if end_off > start_off {
                if out.try_reserve(1).is_err() {
                    return false;
                }
                out.push((start_off, end_off - start_off));
            }
        }
        true
    }

    /// Returns `true` when every Base block in `[0..base_size)` has been
    /// copied or overwritten in Delta.
    pub fn is_fully_materialized(&self) -> bool {
        let total = self.block_count();
        (0..total).all(|b| self.is_block_dirty(b))
    }

    fn set_block_dirty(&mut self, block_idx: u64) {
        let word_idx = (block_idx / 64) as usize;
        let bit = (block_idx % 64) as u32;
        if let Some(word) = self.words.get_mut(word_idx) {
            *word |= 1u64 << bit;
        }
    }
}

fn push_coalesced(
    out: &mut Vec<ReadSegment>,
    file_offset: u64,
    len: u32,
    source: BlockSource,
) -> bool {
    if len == 0 {
        return true;
    }
    if let Some(last) = out.last_mut()
        && last.source == source
        && last.file_offset.checked_add(last.len as u64) == Some(file_offset)
        && let Some(combined) = last.len.checked_add(len)
    {
        last.len = combined;
        return true;
    }
    if out.try_reserve(1).is_err() {
        return false;
    }
    out.push(ReadSegment {
        file_offset,
        len,
        source,
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use proptest::prelude::*;

    #[test]
    fn concurrent_appends_keep_every_appended_byte_visible() {
        let base_size = 4 * SPARSE_BLOCK_BYTES + 1234;
        let mut bm = SparseBitmap::new(base_size).unwrap();
        // Both appends captured the same EOF in pre-write; NTFS placed the
        // second one after the first. Post-write reports NTFS's final EOF.
        let (len1, len2) = (4096u64, 8192u64);
        bm.extend_eof(base_size + len1);
        bm.extend_eof(base_size + len1 + len2);
        // A late completion reporting an older EOF must not shrink it.
        bm.extend_eof(base_size + len1);
        assert_eq!(bm.eof(), base_size + len1 + len2);
        assert_eq!(bm.base_size(), base_size);

        let mut segs = Vec::new();
        assert!(bm.plan_read_segments(base_size, (len1 + len2) as u32, &mut segs));
        assert_eq!(
            segs,
            vec![ReadSegment {
                file_offset: base_size,
                len: (len1 + len2) as u32,
                source: BlockSource::Delta,
            }]
        );
    }

    #[test]
    fn handles_unaligned_edges_large_offsets_and_coalesced_reads() {
        // > 2 GiB file size with partial final block.
        let size = (2u64 << 30) + 1234;
        let mut bm = SparseBitmap::new(size).unwrap();
        assert_eq!(bm.block_count(), (2u64 << 30) / SPARSE_BLOCK_BYTES + 1);
        assert!(!bm.is_fully_materialized());

        // Write crossing blocks 1..=3 with unaligned head & tail.
        let off = SPARSE_BLOCK_BYTES + 100;
        let len = (SPARSE_BLOCK_BYTES as u32) * 2;
        assert_eq!(bm.unaligned_edge_blocks(off, len), (Some(1), Some(3)));
        assert!(bm.mark_range_dirty(off, len as u64));

        // Unaligned write wholly inside clean block 5 reports block 5 once.
        assert_eq!(
            bm.unaligned_edge_blocks(5 * SPARSE_BLOCK_BYTES + 10, 32),
            (Some(5), None)
        );
        // Full block-aligned write needs no staging.
        assert_eq!(
            bm.unaligned_edge_blocks(6 * SPARSE_BLOCK_BYTES, SPARSE_BLOCK_BYTES as u32),
            (None, None)
        );

        // Plan read spanning Base (blk 0), Delta (blks 1..=3), Base (blk 4).
        let mut segs = Vec::new();
        assert!(bm.plan_read_segments(0, (SPARSE_BLOCK_BYTES as u32) * 5, &mut segs));
        assert_eq!(
            segs,
            vec![
                ReadSegment {
                    file_offset: 0,
                    len: SPARSE_BLOCK_BYTES as u32,
                    source: BlockSource::Base,
                },
                ReadSegment {
                    file_offset: SPARSE_BLOCK_BYTES,
                    len: (SPARSE_BLOCK_BYTES as u32) * 3,
                    source: BlockSource::Delta,
                },
                ReadSegment {
                    file_offset: 4 * SPARSE_BLOCK_BYTES,
                    len: SPARSE_BLOCK_BYTES as u32,
                    source: BlockSource::Base,
                },
            ]
        );

        // Overflowing range fails cleanly without panic.
        assert!(!bm.mark_range_dirty(u64::MAX - 8, 64));
        assert!(!bm.plan_read_segments(u64::MAX - 8, 64, &mut segs));
    }

    #[test]
    fn handles_eof_extension_and_truncate_without_resurrecting_base() {
        let mut bm = SparseBitmap::new(4 * SPARSE_BLOCK_BYTES).unwrap();
        // Extending EOF puts new region into Delta (zeroed by NTFS sparse EOF).
        assert!(bm.mark_range_dirty(5 * SPARSE_BLOCK_BYTES, 128));
        assert_eq!(bm.eof(), 5 * SPARSE_BLOCK_BYTES + 128);

        let mut segs = Vec::new();
        assert!(bm.plan_read_segments(
            3 * SPARSE_BLOCK_BYTES,
            3 * SPARSE_BLOCK_BYTES as u32,
            &mut segs
        ));
        assert_eq!(
            segs,
            vec![
                ReadSegment {
                    file_offset: 3 * SPARSE_BLOCK_BYTES,
                    len: SPARSE_BLOCK_BYTES as u32,
                    source: BlockSource::Base,
                },
                ReadSegment {
                    file_offset: 4 * SPARSE_BLOCK_BYTES,
                    len: SPARSE_BLOCK_BYTES as u32 + 128,
                    source: BlockSource::Delta,
                },
                ReadSegment {
                    file_offset: 5 * SPARSE_BLOCK_BYTES + 128,
                    len: SPARSE_BLOCK_BYTES as u32 - 128,
                    source: BlockSource::Zero,
                },
            ]
        );

        // Inspecting the tail block does not mutate `base_size` or `eof`.
        assert_eq!(bm.truncate_tail_block(SPARSE_BLOCK_BYTES + 500), Some(1));
        assert_eq!(bm.base_size(), 4 * SPARSE_BLOCK_BYTES);
        assert_eq!(bm.eof(), 5 * SPARSE_BLOCK_BYTES + 128);

        // Truncating into clean block 1 requests RMW staging for block 1 and clamps `base_size`.
        assert_eq!(bm.truncate(SPARSE_BLOCK_BYTES + 500), Some(1));
        assert!(bm.mark_range_dirty(SPARSE_BLOCK_BYTES, SPARSE_BLOCK_BYTES));
        assert_eq!(bm.base_size(), SPARSE_BLOCK_BYTES + 500);

        // Re-extending EOF later must read `[SPARSE_BLOCK_BYTES + 500 ..]` from Delta/Zero, not Base.
        assert_eq!(bm.truncate(4 * SPARSE_BLOCK_BYTES), None);
        assert!(bm.plan_read_segments(0, 4 * SPARSE_BLOCK_BYTES as u32, &mut segs));
        assert_eq!(segs[0].source, BlockSource::Base);
        assert_eq!(segs[1].source, BlockSource::Delta);
    }

    #[test]
    fn clean_block_ranges_coalesce_and_clamp_final_block() {
        let size = 4 * SPARSE_BLOCK_BYTES + 777;
        let mut bm = SparseBitmap::new(size).unwrap();
        assert!(bm.mark_range_dirty(SPARSE_BLOCK_BYTES, SPARSE_BLOCK_BYTES));
        let mut ranges = Vec::new();
        assert!(bm.clean_block_ranges(&mut ranges));
        assert_eq!(
            ranges,
            vec![
                (0, SPARSE_BLOCK_BYTES),
                (2 * SPARSE_BLOCK_BYTES, 2 * SPARSE_BLOCK_BYTES + 777),
            ]
        );
        for (off, len) in ranges {
            assert!(bm.mark_range_dirty(off, len));
        }
        assert!(bm.is_fully_materialized());
    }

    #[derive(Debug, Clone)]
    enum SparseOp {
        Write { off: u64, len: u32, val: u8 },
        Truncate { new_eof: u64 },
    }

    proptest! {
        #[test]
        fn sparse_bitmap_matches_byte_oracle(
            ops in prop::collection::vec(
                prop_oneof![
                    (0u64..8 * SPARSE_BLOCK_BYTES, 0u32..2 * SPARSE_BLOCK_BYTES as u32, any::<u8>())
                        .prop_map(|(off, len, val)| SparseOp::Write { off, len, val }),
                    (0u64..8 * SPARSE_BLOCK_BYTES).prop_map(|new_eof| SparseOp::Truncate { new_eof }),
                ],
                1..40,
            )
        ) {
            let init_size = 4 * SPARSE_BLOCK_BYTES + 1234;
            let base: Vec<u8> = (0..init_size as usize).map(|i| ((i % 251) + 1) as u8).collect();
            let mut delta = vec![0u8; init_size as usize];
            let mut oracle = base.clone();
            let mut bm = SparseBitmap::new(init_size).unwrap();

            for op in ops {
                match op {
                    SparseOp::Write { off, len, val } => {
                        let (h, t) = bm.unaligned_edge_blocks(off, len);
                        for blk in [h, t].into_iter().flatten() {
                            let start = (blk * SPARSE_BLOCK_BYTES) as usize;
                            let end = ((blk + 1) * SPARSE_BLOCK_BYTES).min(bm.base_size()) as usize;
                            if delta.len() < end {
                                delta.resize(end, 0);
                            }
                            delta[start..end].copy_from_slice(&base[start..end]);
                            assert!(bm.mark_range_dirty(start as u64, (end - start) as u64));
                        }
                        let end = (off + len as u64) as usize;
                        if delta.len() < end {
                            delta.resize(end, 0);
                        }
                        if oracle.len() < end {
                            oracle.resize(end, 0);
                        }
                        delta[off as usize..end].fill(val);
                        oracle[off as usize..end].fill(val);
                        assert!(bm.mark_range_dirty(off, len as u64));
                    }
                    SparseOp::Truncate { new_eof } => {
                        if let Some(tail_blk) = bm.truncate(new_eof) {
                            let blk_start = (tail_blk * SPARSE_BLOCK_BYTES) as usize;
                            let copy_end = new_eof.min(bm.base_size()) as usize;
                            if delta.len() < blk_start + SPARSE_BLOCK_BYTES as usize {
                                delta.resize(blk_start + SPARSE_BLOCK_BYTES as usize, 0);
                            }
                            delta[blk_start..copy_end].copy_from_slice(&base[blk_start..copy_end]);
                            delta[copy_end..blk_start + SPARSE_BLOCK_BYTES as usize].fill(0);
                            assert!(bm.mark_range_dirty(blk_start as u64, SPARSE_BLOCK_BYTES));
                        }
                        delta.resize(new_eof as usize, 0);
                        oracle.resize(new_eof as usize, 0);
                    }
                }

                // Verify full readback matches oracle byte-for-byte.
                let mut segs = Vec::new();
                let total = oracle.len() as u32;
                assert!(bm.plan_read_segments(0, total, &mut segs));
                let mut actual = Vec::with_capacity(oracle.len());
                for seg in segs {
                    let s = seg.file_offset as usize;
                    let e = s + seg.len as usize;
                    match seg.source {
                        BlockSource::Delta => actual.extend_from_slice(&delta[s..e]),
                        BlockSource::Base => actual.extend_from_slice(&base[s..e]),
                        BlockSource::Zero => actual.extend(core::iter::repeat_n(0u8, seg.len as usize)),
                    }
                }
                prop_assert_eq!(actual, oracle.clone());
            }
        }
    }
}

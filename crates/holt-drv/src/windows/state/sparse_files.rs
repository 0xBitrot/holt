//! [`BoxTable`] registry of sparse CoW Delta files: promotion, lookup,
//! rename rekeying, and teardown materialization.

use super::*;

impl BoxTable {
    /// Copies every remaining clean Base block of the sparse Delta files of
    /// `box_id` (or of every box when `None`) into Delta at `PASSIVE_LEVEL`.
    pub fn materialize_box_sparse(&self, box_id: Option<[u8; 16]>) -> Result<(), NtStatus> {
        if ACTIVE_SPARSE_COUNT.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        // Pin the states under the spinlock; materialize after releasing it.
        let pending = self.with_shared(|t| -> Result<Vec<PoolArc<SparseFileState>>, NtStatus> {
            let mut out = Vec::new();
            for bx in t
                .boxes
                .iter()
                .filter(|b| box_id.is_none_or(|id| b.box_id == id))
            {
                for (_, sparse) in &bx.sparse_files {
                    if sparse.fully_materialized.load(Ordering::Acquire) {
                        continue;
                    }
                    out.try_reserve(1)
                        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                    out.push(sparse.clone());
                }
            }
            Ok(out)
        })?;
        for sparse in &pending {
            sparse.materialize_to_disk()?;
        }
        Ok(())
    }

    /// Registers a promoted large sparse CoW file alongside its `META.LOG` promotion.
    pub fn register_sparse_promotion(
        &self,
        pid: u32,
        base_upper: Vec<u16>,
        delta_upper: Vec<u16>,
        sparse: PoolArc<SparseFileState>,
    ) -> NtStatus {
        let mut dropped_old: Option<PoolArc<SparseFileState>> = None;
        let pending = self.with_exclusive(|t| {
            let Some(pe) = t.pids.iter().find(|p| p.pid == pid) else {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            };
            let Some(bx) = t.boxes.iter_mut().find(|b| b.box_id == pe.box_id) else {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            };
            if let Some(slot) = bx
                .sparse_files
                .iter_mut()
                .find(|(k, _)| k.as_slice() == delta_upper.as_slice())
            {
                dropped_old = Some(core::mem::replace(&mut slot.1, sparse));
            } else {
                if bx.sparse_files.try_reserve(1).is_err() {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                bx.sparse_files.push((delta_upper, sparse));
                ACTIVE_SPARSE_COUNT.fetch_add(1, Ordering::AcqRel);
            }
            let was_promoted = bx.overlay.is_promoted(&base_upper);
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::FsPromotedAdd, &base_upper, None, false)
            });
            bx.overlay.mark_promoted(base_upper, false);
            if !was_promoted {
                bx.cow_promotions.fetch_add(1, Ordering::Relaxed);
            }
            bx.tombstone_count
                .store(bx.overlay.tombstone_count() as u64, Ordering::Relaxed);
            Ok(finish_journal(bx, bytes))
        });
        drop(dropped_old);
        match pending {
            Ok(journal) => {
                if let Some(j) = journal {
                    j.flush();
                }
                STATUS_SUCCESS
            }
            Err(st) => st,
        }
    }

    /// Returns the shared [`SparseFileState`] for `delta_upper` in `pid`'s sandbox.
    pub fn lookup_sparse_for_pid(
        &self,
        pid: u32,
        delta_upper: &[u16],
    ) -> Option<PoolArc<SparseFileState>> {
        if ACTIVE_SPARSE_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let pe = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pe.box_id)?;
            bx.sparse_files
                .iter()
                .find(|(k, _)| k.as_slice() == delta_upper)
                .map(|(_, st)| st.clone())
        })
    }

    /// Removes `delta_upper` from `box_id`'s sparse file registry and returns it.
    pub fn remove_sparse_for_delta(
        &self,
        box_id: [u8; 16],
        delta_upper: &[u16],
    ) -> Option<PoolArc<SparseFileState>> {
        if ACTIVE_SPARSE_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            let pos = bx
                .sparse_files
                .iter()
                .position(|(k, _)| k.as_slice() == delta_upper)?;
            ACTIVE_SPARSE_COUNT.fetch_sub(1, Ordering::AcqRel);
            Some(bx.sparse_files.swap_remove(pos).1)
        })
    }

    /// Rekeys (or evicts overwritten destination) sparse Delta entries across an
    /// intra-`OverlayCoW` rename.
    pub fn rekey_sparse_delta(
        &self,
        pid: u32,
        src_delta: &[u16],
        dst_delta: Vec<u16>,
        is_dir: bool,
    ) {
        if src_delta == dst_delta.as_slice() || ACTIVE_SPARSE_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        if !is_dir {
            let cloned_for_state = try_clone_u16(&dst_delta);
            let (replaced, moved) = self.with_exclusive(|t| {
                let Some(pe) = t.pids.iter().find(|p| p.pid == pid) else {
                    return (None, None);
                };
                let Some(bx) = t.boxes.iter_mut().find(|b| b.box_id == pe.box_id) else {
                    return (None, None);
                };
                let replaced = bx
                    .sparse_files
                    .iter()
                    .position(|(k, _)| k.as_slice() == dst_delta.as_slice())
                    .map(|pos| {
                        ACTIVE_SPARSE_COUNT.fetch_sub(1, Ordering::AcqRel);
                        bx.sparse_files.swap_remove(pos).1
                    });
                let moved = bx
                    .sparse_files
                    .iter_mut()
                    .find(|(k, _)| k.as_slice() == src_delta)
                    .map(|(k, st)| {
                        *k = dst_delta;
                        st.clone()
                    });
                (replaced, moved)
            });
            // Drop any displaced `SparseFileState` (and its `EX_PUSH_LOCK`) at PASSIVE_LEVEL.
            drop(replaced);
            if let (Some(st), Some(delta_copy)) = (moved, cloned_for_state) {
                st.update_delta_upper(delta_copy);
            }
            return;
        }

        let mut src_prefix = Vec::new();
        if src_prefix.try_reserve_exact(src_delta.len() + 1).is_err() {
            return;
        }
        src_prefix.extend_from_slice(src_delta);
        src_prefix.push(b'\\' as u16);

        let updates = self.with_exclusive(|t| {
            let mut moved = Vec::new();
            let Some(pe) = t.pids.iter().find(|p| p.pid == pid) else {
                return moved;
            };
            let Some(bx) = t.boxes.iter_mut().find(|b| b.box_id == pe.box_id) else {
                return moved;
            };
            for (k, st) in &mut bx.sparse_files {
                if !k.starts_with(&src_prefix) {
                    continue;
                }
                let suffix = &k[src_delta.len()..];
                let Some(new_len) = dst_delta.len().checked_add(suffix.len()) else {
                    continue;
                };
                let mut new_key = Vec::new();
                if new_key.try_reserve_exact(new_len).is_err() {
                    continue;
                }
                new_key.extend_from_slice(&dst_delta);
                new_key.extend_from_slice(suffix);
                let Some(delta_copy) = try_clone_u16(&new_key) else {
                    continue;
                };
                if moved.try_reserve(1).is_err() {
                    continue;
                }
                *k = new_key;
                moved.push((st.clone(), delta_copy));
            }
            moved
        });
        for (st, delta_copy) in updates {
            st.update_delta_upper(delta_copy);
        }
    }
}

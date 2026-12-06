//! [`BoxTable`] registry overlay queries and journaled registry mutations.

use super::*;

impl BoxTable {
    /// Queries registry overlay state (`is_promoted`, `is_base_hidden`) for `key_upper`.
    pub fn reg_state_for_pid(&self, pid: u32, key_upper: &[u16]) -> (bool, bool) {
        self.with_shared(|t| {
            let Some(pe) = t.pids.iter().find(|p| p.pid == pid) else {
                return (false, false);
            };
            let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id) else {
                return (false, false);
            };
            (
                bx.reg_overlay.is_promoted(key_upper),
                bx.reg_overlay.is_base_hidden(key_upper),
            )
        })
    }

    /// Marks `key_upper` as promoted in the box's private registry hive.
    pub fn mark_reg_promoted(&self, pid: u32, key_upper: Vec<u16>) {
        let pending = self.with_exclusive(|t| {
            let pe = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter_mut().find(|b| b.box_id == pe.box_id)?;
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::RegPromotedAdd, &key_upper, None, true)
            });
            bx.reg_overlay.mark_promoted(key_upper, true);
            bx.reg_generation.fetch_add(1, Ordering::Release);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Commits a completed registry key rename (`src_upper` -> `dst_upper`),
    /// rekeying any promoted subtree and journaling `RegRename`.
    pub fn commit_reg_rename(&self, box_id: [u8; 16], src_upper: &[u16], dst_upper: Vec<u16>) {
        let pending = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::RegRename, src_upper, Some(&dst_upper), true)
            });
            bx.reg_overlay.commit_rename(src_upper, dst_upper, true);
            bx.reg_generation.fetch_add(1, Ordering::Release);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Marks `key_upper` as tombstoned in box `box_id`'s registry overlay index.
    pub fn mark_reg_tombstone_in_box(&self, box_id: [u8; 16], key_upper: Vec<u16>) {
        let pending = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::RegTombstoneAdd, &key_upper, None, true)
            });
            bx.reg_overlay.mark_tombstone(key_upper);
            bx.reg_generation.fetch_add(1, Ordering::Release);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Marks `(key_upper, val_upper)` as tombstoned in box `box_id`'s registry overlay.
    pub fn mark_reg_value_tombstone_in_box(
        &self,
        box_id: [u8; 16],
        key_upper: Vec<u16>,
        val_upper: Vec<u16>,
    ) {
        let pending = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(
                    buf,
                    MetaOp::RegValueTombstoneAdd,
                    &key_upper,
                    Some(&val_upper),
                    false,
                )
            });
            bx.reg_overlay.mark_value_tombstone(key_upper, val_upper);
            bx.reg_generation.fetch_add(1, Ordering::Release);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Clears a value tombstone on `SetValueKey` completion and advances `reg_generation`.
    pub fn clear_reg_value_tombstone_in_box(
        &self,
        box_id: [u8; 16],
        key_upper: &[u16],
        val_upper: &[u16],
    ) {
        let pending = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            bx.reg_generation.fetch_add(1, Ordering::Release);
            if bx.reg_overlay.clear_value_tombstone(key_upper, val_upper) {
                let bytes = encode_if_streaming(bx, |buf| {
                    push_record(
                        buf,
                        MetaOp::RegValueTombstoneRemove,
                        key_upper,
                        Some(val_upper),
                        false,
                    )
                });
                finish_journal(bx, bytes)
            } else {
                None
            }
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Advances the registry mutation generation counter for `pid`'s sandbox.
    pub fn bump_reg_generation(&self, pid: u32) {
        self.with_shared(|t| {
            if let Some(pe) = t.pids.iter().find(|p| p.pid == pid)
                && let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id)
            {
                bx.reg_generation.fetch_add(1, Ordering::Release);
            }
        });
    }

    /// Returns the current registry mutation generation counter for `box_id`.
    pub fn reg_generation_for_box(&self, box_id: [u8; 16]) -> u64 {
        self.with_shared(|t| {
            t.boxes
                .iter()
                .find(|b| b.box_id == box_id)
                .map_or(0, |bx| bx.reg_generation.load(Ordering::Acquire))
        })
    }

    /// Queries `(is_promoted, is_hidden_or_opaque, is_value_tombstoned)` for `key_upper` and `val_upper`.
    pub fn reg_query_context_for_pid(
        &self,
        pid: u32,
        key_upper: &[u16],
        val_upper: &[u16],
    ) -> (bool, bool, bool) {
        self.with_shared(|t| {
            let Some(pe) = t.pids.iter().find(|p| p.pid == pid) else {
                return (false, false, false);
            };
            let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id) else {
                return (false, false, false);
            };
            (
                bx.reg_overlay.is_promoted(key_upper),
                bx.reg_overlay.is_base_hidden(key_upper) || bx.reg_overlay.is_opaque(key_upper),
                bx.reg_overlay.is_value_tombstoned(key_upper, val_upper),
            )
        })
    }

    /// Runs `f` with shared access to `box_id`'s `reg_overlay` and current generation.
    pub fn with_reg_overlay<R>(
        &self,
        box_id: [u8; 16],
        f: impl FnOnce(&BoxOverlayIndex, u64) -> R,
    ) -> Option<R> {
        self.with_shared(|t| {
            let bx = t.boxes.iter().find(|b| b.box_id == box_id)?;
            let reg_gen = bx.reg_generation.load(Ordering::Acquire);
            Some(f(&bx.reg_overlay, reg_gen))
        })
    }

    /// Returns a shared reference to the box's kernel `\REGISTRY\A\HOLT_<hex>` root handle.
    pub fn hive_root_for_box(&self, box_id: [u8; 16]) -> Option<PoolArc<KernelHiveRoot>> {
        self.with_shared(|t| {
            t.boxes
                .iter()
                .find(|b| b.box_id == box_id)
                .and_then(|b| b.hive_root.clone())
        })
    }
}

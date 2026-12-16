//! Non-paged kernel sandbox table and process lineage map protected by an
//! `EX_SPIN_LOCK` (safe up to `DISPATCH_LEVEL`, including WFP callouts).

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use holt_abi::{MountMode, NetworkMode, PolicyBlobView, ReplyStatsPayload};
use holt_vfs_core::meta_log::{MetaOp, compact_meta_log};
use holt_vfs_core::{
    BoxOverlayIndex, CanonicalNtPath, MountResolution, has_allowed_descendant_view,
};

use super::ffi::{
    ExAcquireSpinLockExclusive, ExAcquireSpinLockShared, ExReleaseSpinLockExclusive,
    ExReleaseSpinLockShared, NtStatus, STATUS_INSUFFICIENT_RESOURCES, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_RETRY, STATUS_SUCCESS,
};
use super::meta::{MetaLogWriter, PendingJournal, push_record};
use super::sparse::SparseFileState;

mod primitives;
mod registry;
mod sparse_files;

pub use primitives::{KernelHiveRoot, KernelPushLock, PoolArc};
pub(crate) use primitives::{reclaim_raw, try_box_raw, try_clone_u16};

pub struct BoxEntry {
    pub box_id: [u8; 16],
    pub network_mode: NetworkMode,
    pub box_root_upper: Vec<u16>,
    pub policy_blob: Vec<u8>,
    pub overlay: BoxOverlayIndex,
    pub reg_overlay: BoxOverlayIndex,
    pub hive_root: Option<PoolArc<KernelHiveRoot>>,
    pub meta_writer: Option<PoolArc<MetaLogWriter>>,
    pub meta_seq: u64,
    pub sparse_files: Vec<(Vec<u16>, PoolArc<SparseFileState>)>,
    pub hid_allowlist: Vec<Vec<u16>>,
    pub active_processes: AtomicU32,
    pub denied_opens: AtomicU32,
    pub cow_promotions: AtomicU64,
    pub tombstone_count: AtomicU64,
    pub blocked_hid_opens: AtomicU64,
    pub blocked_net_flows: AtomicU64,
    pub reg_generation: AtomicU64,
}

static ACTIVE_SPARSE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Materialize-then-remove passes `unregister_box` makes before asking the
/// caller to retry because sparse files kept appearing.
const UNREGISTER_MATERIALIZE_ATTEMPTS: usize = 3;

#[derive(Clone, Copy)]
pub struct PidEntry {
    pub pid: u32,
    pub creation_time: u64,
    pub box_id: [u8; 16],
}

static ACTIVE_PID_COUNT: AtomicU32 = AtomicU32::new(0);

struct TableInner {
    boxes: Vec<BoxEntry>,
    pids: Vec<PidEntry>,
}

/// Global non-paged sandbox registry synchronized via `EX_SPIN_LOCK`.
pub struct BoxTable {
    lock: UnsafeCell<u32>,
    inner: UnsafeCell<TableInner>,
}

// SAFETY: All accesses to `inner` are serialized through `EX_SPIN_LOCK`
// (`ExAcquireSpinLockShared` for readers, `ExAcquireSpinLockExclusive` for writers).
unsafe impl Sync for BoxTable {}

impl BoxTable {
    pub const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            inner: UnsafeCell::new(TableInner {
                boxes: Vec::new(),
                pids: Vec::new(),
            }),
        }
    }

    fn with_shared<R>(&self, f: impl FnOnce(&TableInner) -> R) -> R {
        // SAFETY: `lock` is a resident non-paged `EX_SPIN_LOCK` valid at IRQL <= DISPATCH_LEVEL.
        let irql = unsafe { ExAcquireSpinLockShared(self.lock.get()) };
        // SAFETY: Shared spinlock guarantees no concurrent mutable reference to `inner`.
        let res = f(unsafe { &*self.inner.get() });
        // SAFETY: Releases the exact lock acquired above at the saved IRQL.
        unsafe { ExReleaseSpinLockShared(self.lock.get(), irql) };
        res
    }

    fn with_exclusive<R>(&self, f: impl FnOnce(&mut TableInner) -> R) -> R {
        // SAFETY: `lock` is a resident non-paged `EX_SPIN_LOCK` valid at IRQL <= DISPATCH_LEVEL.
        let irql = unsafe { ExAcquireSpinLockExclusive(self.lock.get()) };
        // SAFETY: Exclusive spinlock guarantees unique mutable access to `inner`.
        let res = f(unsafe { &mut *self.inner.get() });
        // SAFETY: Releases the exact lock acquired above at the saved IRQL.
        unsafe { ExReleaseSpinLockExclusive(self.lock.get(), irql) };
        res
    }

    /// Returns the sandbox UUID owning `pid`, if confined.
    pub fn box_id_for_pid(&self, pid: u32) -> Option<[u8; 16]> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| t.pids.iter().find(|p| p.pid == pid).map(|p| p.box_id))
    }

    /// Evaluates a canonical NT path against `pid`'s compiled policy blob.
    pub fn lookup_path_for_pid(&self, pid: u32, path: &CanonicalNtPath) -> Option<MountResolution> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let pid_entry = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pid_entry.box_id)?;
            let view = PolicyBlobView::parse_trusted(&bx.policy_blob)?;
            Some(lookup_view(view, path))
        })
    }

    /// Runs `f` with a shared reference to the `BoxEntry` owning `pid`.
    pub fn with_box_for_pid<R>(&self, pid: u32, f: impl FnOnce(&BoxEntry) -> R) -> Option<R> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let pid_entry = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pid_entry.box_id)?;
            Some(f(bx))
        })
    }

    /// Runs `f` with a shared reference to the `BoxEntry` identified by `box_id`.
    pub fn with_box<R>(&self, box_id: [u8; 16], f: impl FnOnce(&BoxEntry) -> R) -> Option<R> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let bx = t.boxes.iter().find(|b| b.box_id == box_id)?;
            Some(f(bx))
        })
    }

    /// Evaluates `path` and queries `OverlayCoW` state in a single shared lock acquisition.
    /// The third tuple element is `true` only when `res.mode == MountMode::Deny` and `path`
    /// is a strict ancestor of at least one allowed mount rule.
    pub fn lookup_path_and_cow(
        &self,
        pid: u32,
        path: &CanonicalNtPath,
        base_upper: &[u16],
    ) -> Option<(MountResolution, (bool, bool, bool), bool)> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let pid_entry = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pid_entry.box_id)?;
            let view = PolicyBlobView::parse_trusted(&bx.policy_blob)?;
            let res = lookup_view(view, path);
            let is_mount_ancestor =
                res.mode == MountMode::Deny && has_allowed_descendant_view(view, path);
            let cow = (
                bx.overlay.is_promoted(base_upper),
                bx.overlay.is_base_hidden(base_upper),
                bx.overlay.is_delete_stub(base_upper),
            );
            Some((res, cow, is_mount_ancestor))
        })
    }

    /// Increments `denied_opens` for the box owning `pid`.
    pub fn record_denied_open(&self, pid: u32) {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        self.with_shared(|t| {
            if let Some(pe) = t.pids.iter().find(|p| p.pid == pid)
                && let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id)
            {
                bx.denied_opens.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// Returns `NetworkMode` for `pid` and optionally increments `blocked_net_flows`.
    pub fn network_mode_for_pid(&self, pid: u32) -> Option<NetworkMode> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let pe = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pe.box_id)?;
            Some(bx.network_mode)
        })
    }

    /// Increments `blocked_net_flows` for the box owning `pid`.
    pub fn record_blocked_net(&self, pid: u32) {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        self.with_shared(|t| {
            if let Some(pe) = t.pids.iter().find(|p| p.pid == pid)
                && let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id)
            {
                bx.blocked_net_flows.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// Checks whether a canonicalized `\Device\Hid*` path is present in `pid`'s HID allowlist.
    pub fn is_hid_path_allowed(&self, pid: u32, canonical_upper: &[u16]) -> bool {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return true;
        }
        self.with_shared(|t| {
            let Some(pe) = t.pids.iter().find(|p| p.pid == pid) else {
                return true;
            };
            let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id) else {
                return true;
            };
            bx.hid_allowlist
                .iter()
                .any(|allowed| allowed.as_slice() == canonical_upper)
        })
    }

    /// Increments `blocked_hid_opens` for the box owning `pid`.
    pub fn record_blocked_hid(&self, pid: u32) {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        self.with_shared(|t| {
            if let Some(pe) = t.pids.iter().find(|p| p.pid == pid)
                && let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id)
            {
                bx.blocked_hid_opens.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// Returns the sandbox UUID and canonical uppercase `box_root` owning `pid`.
    pub fn box_context_for_pid(&self, pid: u32) -> Option<([u8; 16], Vec<u16>)> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let pe = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pe.box_id)?;
            let root = try_clone_u16(&bx.box_root_upper)?;
            Some((bx.box_id, root))
        })
    }

    /// Queries the CoW overlay state (`is_promoted`, `is_base_hidden`, `is_delete_stub`).
    pub fn cow_state_for_pid(&self, pid: u32, base_upper: &[u16]) -> Option<(bool, bool, bool)> {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with_shared(|t| {
            let pe = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pe.box_id)?;
            Some((
                bx.overlay.is_promoted(base_upper),
                bx.overlay.is_base_hidden(base_upper),
                bx.overlay.is_delete_stub(base_upper),
            ))
        })
    }

    /// Returns `true` if a direct Base child `child_upper` inside `dir_upper`
    /// is hidden by a tombstone or opaque directory in `box_id`'s sandbox.
    /// Keyed by box for callers that run after the requesting process may have exited.
    pub fn is_cow_base_child_hidden_in_box(
        &self,
        box_id: [u8; 16],
        dir_upper: &[u16],
        child_upper: &[u16],
    ) -> bool {
        self.with_shared(|t| {
            t.boxes
                .iter()
                .find(|b| b.box_id == box_id)
                .is_some_and(|bx| bx.overlay.is_base_child_hidden(dir_upper, child_upper))
        })
    }

    /// Drops the promotion of `base_upper` in box `box_id` after its Delta copy
    /// disappeared without the Base entry being deleted, so opens fall back to Base.
    pub fn forget_cow_promotion_in_box(&self, box_id: [u8; 16], base_upper: &[u16]) {
        let pending = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::FsPromotedRemove, base_upper, None, false)
            });
            bx.overlay.forget_promotion(base_upper);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Marks `base_upper` as having a zero-byte Delta delete stub.
    pub fn mark_cow_delete_stub(&self, pid: u32, base_upper: Vec<u16>) {
        self.with_exclusive(|t| {
            if let Some(pe) = t.pids.iter().find(|p| p.pid == pid)
                && let Some(bx) = t.boxes.iter_mut().find(|b| b.box_id == pe.box_id)
            {
                bx.overlay.mark_delete_stub(base_upper);
            }
        });
    }

    /// Marks `base_upper` as promoted in Delta for `box_id` and updates box telemetry.
    pub fn mark_cow_promoted_in_box(&self, box_id: [u8; 16], base_upper: Vec<u16>, is_dir: bool) {
        let pending = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            let was_promoted = bx.overlay.is_promoted(&base_upper);
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::FsPromotedAdd, &base_upper, None, is_dir)
            });
            bx.overlay.mark_promoted(base_upper, is_dir);
            if !was_promoted {
                bx.cow_promotions.fetch_add(1, Ordering::Relaxed);
            }
            bx.tombstone_count
                .store(bx.overlay.tombstone_count() as u64, Ordering::Relaxed);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Returns `true` if `base_upper` is visible in `pid`'s merged view: not
    /// tombstoned, not under a tombstoned or opaque ancestor, and not an
    /// opaque directory whose Base children are hidden.
    pub fn cow_base_content_visible(&self, pid: u32, base_upper: &[u16]) -> bool {
        self.with_shared(|t| {
            let Some(pe) = t.pids.iter().find(|p| p.pid == pid) else {
                return false;
            };
            let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id) else {
                return false;
            };
            !bx.overlay.is_base_hidden(base_upper) && !bx.overlay.is_opaque(base_upper)
        })
    }

    /// Records a completed intra-`OverlayCoW` rename and updates box telemetry.
    pub fn commit_cow_rename(
        &self,
        pid: u32,
        src_upper: &[u16],
        dst_upper: Vec<u16>,
        is_dir: bool,
    ) {
        let pending = self.with_exclusive(|t| {
            let pe = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter_mut().find(|b| b.box_id == pe.box_id)?;
            let was_promoted = bx.overlay.is_promoted(&dst_upper);
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::FsRename, src_upper, Some(&dst_upper), is_dir)
            });
            bx.overlay.commit_rename(src_upper, dst_upper, is_dir);
            if !was_promoted {
                bx.cow_promotions.fetch_add(1, Ordering::Relaxed);
            }
            bx.tombstone_count
                .store(bx.overlay.tombstone_count() as u64, Ordering::Relaxed);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Tombstones `base_upper` in box `box_id`. Keyed by box rather than PID
    /// because deletes commit at handle cleanup, which can run after the
    /// deleting process has left the lineage table.
    pub fn mark_cow_tombstone_in_box(&self, box_id: [u8; 16], base_upper: Vec<u16>) {
        let pending = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            let bytes = encode_if_streaming(bx, |buf| {
                push_record(buf, MetaOp::FsTombstoneAdd, &base_upper, None, false)
            });
            bx.overlay.mark_tombstone(base_upper);
            bx.tombstone_count
                .store(bx.overlay.tombstone_count() as u64, Ordering::Relaxed);
            finish_journal(bx, bytes)
        });
        if let Some(j) = pending {
            j.flush();
        }
    }

    /// Registers a newly suspended root process and its validated mount policy.
    #[allow(clippy::too_many_arguments)]
    pub fn register_box(
        &self,
        box_id: [u8; 16],
        root_pid: u32,
        creation_time: u64,
        network_mode: NetworkMode,
        box_root_upper: Vec<u16>,
        policy_blob: Vec<u8>,
        overlay: BoxOverlayIndex,
        reg_overlay: BoxOverlayIndex,
        hive_root: Option<PoolArc<KernelHiveRoot>>,
        meta_writer: Option<PoolArc<MetaLogWriter>>,
    ) -> NtStatus {
        let initial_promotions = overlay.promoted_entries().count() as u64;
        let initial_tombstones = overlay.tombstone_count() as u64;
        // Keep handle/file drops outside `EX_SPIN_LOCK` (`DISPATCH_LEVEL`).
        let mut pending_hive_root = hive_root;
        let mut pending_writer = meta_writer;
        self.with_exclusive(|t| {
            if t.boxes.iter().any(|b| b.box_id == box_id)
                || t.pids.iter().any(|p| p.pid == root_pid)
            {
                return STATUS_OBJECT_NAME_COLLISION;
            }
            if t.boxes.try_reserve(1).is_err() || t.pids.try_reserve(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            t.boxes.push(BoxEntry {
                box_id,
                network_mode,
                box_root_upper,
                policy_blob,
                overlay,
                reg_overlay,
                hive_root: pending_hive_root.take(),
                meta_writer: pending_writer.take(),
                meta_seq: 0,
                sparse_files: Vec::new(),
                hid_allowlist: Vec::new(),
                active_processes: AtomicU32::new(1),
                denied_opens: AtomicU32::new(0),
                cow_promotions: AtomicU64::new(initial_promotions),
                tombstone_count: AtomicU64::new(initial_tombstones),
                blocked_hid_opens: AtomicU64::new(0),
                blocked_net_flows: AtomicU64::new(0),
                reg_generation: AtomicU64::new(1),
            });
            t.pids.push(PidEntry {
                pid: root_pid,
                creation_time,
                box_id,
            });
            ACTIVE_PID_COUNT.store(t.pids.len() as u32, Ordering::Release);
            STATUS_SUCCESS
        })
    }

    /// Removes a box and all tracked PIDs belonging to it.
    ///
    /// Sparse Delta files are materialized first, while the box is still
    /// registered: their clean-block bitmaps live only in memory, so dropping
    /// one before every Base block reached Delta would persist a Delta with
    /// zero-filled holes. If that fails (disk full, Base unavailable) the box
    /// stays registered and the error is returned, so the broker can retry.
    pub fn unregister_box(&self, box_id: [u8; 16]) -> NtStatus {
        for _ in 0..UNREGISTER_MATERIALIZE_ATTEMPTS {
            if let Err(st) = self.materialize_box_sparse(Some(box_id)) {
                return st;
            }
            // Move owned `Vec`s out before dropping so compaction and deallocation
            // run at `PASSIVE_LEVEL` without any spinlock held.
            let removed = self.with_exclusive(|t| {
                let pos = t.boxes.iter().position(|b| b.box_id == box_id)?;
                if t.boxes[pos]
                    .sparse_files
                    .iter()
                    .any(|(_, s)| !s.fully_materialized.load(Ordering::Acquire))
                {
                    // A sparse file was promoted after the pass above.
                    return Some(None);
                }
                t.pids.retain(|p| p.box_id != box_id);
                ACTIVE_PID_COUNT.store(t.pids.len() as u32, Ordering::Release);
                Some(Some(t.boxes.swap_remove(pos)))
            });
            match removed {
                None => return STATUS_OBJECT_NAME_NOT_FOUND,
                Some(None) => continue,
                Some(Some(entry)) => {
                    if !entry.sparse_files.is_empty() {
                        ACTIVE_SPARSE_COUNT.fetch_sub(entry.sparse_files.len(), Ordering::AcqRel);
                    }
                    if let Some(writer) = entry.meta_writer.as_ref() {
                        writer.compact_and_close(&entry.overlay, &entry.reg_overlay);
                    }
                    drop(entry);
                    return STATUS_SUCCESS;
                }
            }
        }
        STATUS_RETRY
    }

    /// Propagates confinement from `creator_pid` or `parent_pid` to `child_pid`.
    ///
    /// Returns a failure status only when a confined process spawns a child and
    /// the PID table cannot grow; the caller must then reject child creation.
    pub fn attach_child_if_parent_confined(
        &self,
        creator_pid: u32,
        parent_pid: u32,
        child_pid: u32,
        creation_time: u64,
    ) -> NtStatus {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return STATUS_SUCCESS;
        }
        self.with_exclusive(|t| {
            let creator = if creator_pid > 4 {
                t.pids.iter().find(|p| p.pid == creator_pid).copied()
            } else {
                None
            };
            let parent = if parent_pid > 4 {
                t.pids.iter().find(|p| p.pid == parent_pid).copied()
            } else {
                None
            };
            let Some(owner) = creator.or(parent) else {
                return STATUS_SUCCESS;
            };

            if let Some(pos) = t.pids.iter().position(|p| p.pid == child_pid) {
                let existing = t.pids[pos];
                if existing.creation_time == creation_time && existing.box_id == owner.box_id {
                    return STATUS_SUCCESS;
                }
                // OS reused `child_pid` before the prior instance detached; rebind cleanly.
                if let Some(old_bx) = t.boxes.iter().find(|b| b.box_id == existing.box_id) {
                    let _ = old_bx.active_processes.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |v| Some(v.saturating_sub(1)),
                    );
                }
                t.pids[pos] = PidEntry {
                    pid: child_pid,
                    creation_time,
                    box_id: owner.box_id,
                };
                if let Some(bx) = t.boxes.iter().find(|b| b.box_id == owner.box_id) {
                    bx.active_processes.fetch_add(1, Ordering::Relaxed);
                }
                return STATUS_SUCCESS;
            }
            if t.pids.try_reserve(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            t.pids.push(PidEntry {
                pid: child_pid,
                creation_time,
                box_id: owner.box_id,
            });
            ACTIVE_PID_COUNT.store(t.pids.len() as u32, Ordering::Release);
            if let Some(bx) = t.boxes.iter().find(|b| b.box_id == owner.box_id) {
                bx.active_processes.fetch_add(1, Ordering::Relaxed);
            }
            STATUS_SUCCESS
        })
    }

    /// Detaches an exiting process from the lineage table.
    pub fn detach_pid(&self, pid: u32) {
        if ACTIVE_PID_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        self.with_exclusive(|t| {
            if let Some(pos) = t.pids.iter().position(|p| p.pid == pid) {
                let removed = t.pids.swap_remove(pos);
                ACTIVE_PID_COUNT.store(t.pids.len() as u32, Ordering::Release);
                if let Some(bx) = t.boxes.iter().find(|b| b.box_id == removed.box_id) {
                    let _ =
                        bx.active_processes
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                                Some(v.saturating_sub(1))
                            });
                }
            }
        });
    }

    /// Replaces the HID device path allowlist for `box_id`.
    pub fn update_hid_allowlist(&self, box_id: [u8; 16], entries: Vec<Vec<u16>>) -> NtStatus {
        let old = self.with_exclusive(|t| {
            let bx = t.boxes.iter_mut().find(|b| b.box_id == box_id)?;
            Some(core::mem::replace(&mut bx.hid_allowlist, entries))
        });
        match old {
            Some(prev) => {
                drop(prev);
                STATUS_SUCCESS
            }
            None => STATUS_OBJECT_NAME_NOT_FOUND,
        }
    }

    /// Queries current counters for `box_id`.
    pub fn query_stats(&self, box_id: [u8; 16]) -> Option<ReplyStatsPayload> {
        self.with_shared(|t| {
            let bx = t.boxes.iter().find(|b| b.box_id == box_id)?;
            Some(ReplyStatsPayload {
                active_processes: bx.active_processes.load(Ordering::Relaxed),
                denied_opens: bx.denied_opens.load(Ordering::Relaxed),
                cow_promotions: bx.cow_promotions.load(Ordering::Relaxed),
                tombstone_count: bx.tombstone_count.load(Ordering::Relaxed),
                blocked_hid_opens: bx.blocked_hid_opens.load(Ordering::Relaxed),
                blocked_net_flows: bx.blocked_net_flows.load(Ordering::Relaxed),
            })
        })
    }

    /// Releases every allocated box and PID vector prior to driver unload.
    pub fn clear_all(&self) {
        let (boxes, pids) = self.with_exclusive(|t| {
            ACTIVE_PID_COUNT.store(0, Ordering::Release);
            ACTIVE_SPARSE_COUNT.store(0, Ordering::Release);
            (core::mem::take(&mut t.boxes), core::mem::take(&mut t.pids))
        });
        for entry in &boxes {
            // Best effort: a non-mandatory unload already refused to detach
            // when this failed (`filter_unload`), so only a mandatory unload
            // can still leave holes here.
            for (_, sparse) in &entry.sparse_files {
                let _ = sparse.materialize_to_disk();
            }
            if let Some(writer) = entry.meta_writer.as_ref() {
                writer.compact_and_close(&entry.overlay, &entry.reg_overlay);
            }
        }
        drop(boxes);
        drop(pids);
    }
}

fn encode_if_streaming(
    bx: &BoxEntry,
    encode: impl FnOnce(&mut Vec<u8>) -> bool,
) -> Option<Vec<u8>> {
    let writer = bx.meta_writer.as_ref()?;
    if writer.needs_compaction() {
        return None;
    }
    let mut buf = Vec::new();
    encode(&mut buf).then_some(buf)
}

fn finish_journal(bx: &mut BoxEntry, bytes: Option<Vec<u8>>) -> Option<PendingJournal> {
    let seq = bx.meta_seq;
    bx.meta_seq = bx.meta_seq.wrapping_add(1);
    let writer = bx.meta_writer.as_ref()?.clone();
    if writer.needs_compaction()
        && let Some(snapshot) = compact_meta_log(&bx.overlay, &bx.reg_overlay)
    {
        return Some(PendingJournal::Snapshot {
            writer,
            seq,
            snapshot,
        });
    }
    Some(PendingJournal::Append { writer, seq, bytes })
}

/// Evaluates `path` directly against a zero-copy `PolicyBlobView` without heap allocation.
fn lookup_view(view: PolicyBlobView<'_>, path: &CanonicalNtPath) -> MountResolution {
    let Ok(root) = view.node(0) else {
        return MountResolution {
            mode: MountMode::Deny,
            flags: 0,
            rule_node: 0,
            matched_depth: 0,
        };
    };
    let mut best = MountResolution {
        mode: root.mount_mode().unwrap_or_else(|| view.default_mode()),
        flags: root.flags,
        rule_node: 0,
        matched_depth: 0,
    };

    let mut curr_idx = 0u32;
    for (depth, seg) in path.all_segments().iter().enumerate() {
        let Ok(curr) = view.node(curr_idx) else {
            break;
        };
        let Ok(Some(next_idx)) = view.find_child(curr, seg) else {
            break;
        };
        curr_idx = next_idx;
        let Ok(next_node) = view.node(curr_idx) else {
            break;
        };
        if let Some(mode) = next_node.mount_mode() {
            best = MountResolution {
                mode,
                flags: next_node.flags,
                rule_node: curr_idx,
                matched_depth: depth + 1,
            };
        }
    }
    best
}

pub static BOX_TABLE: BoxTable = BoxTable::new();

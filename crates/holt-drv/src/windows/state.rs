//! Non-paged kernel sandbox table and process lineage map protected by an
//! `EX_SPIN_LOCK` (safe up to `DISPATCH_LEVEL`, including WFP callouts).

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use holt_abi::{MountMode, NetworkMode, PolicyBlobView, ReplyStatsPayload, TierMode};
use holt_vfs_core::{CanonicalNtPath, MountResolution};

use super::ffi::{
    ExAcquireSpinLockExclusive, ExAcquireSpinLockShared, ExReleaseSpinLockExclusive,
    ExReleaseSpinLockShared, NtStatus, STATUS_INSUFFICIENT_RESOURCES, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};

pub struct BoxEntry {
    pub box_id: [u8; 16],
    pub network_mode: NetworkMode,
    pub _tier_mode: TierMode,
    pub policy_blob: Vec<u8>,
    pub hid_allowlist: Vec<Vec<u16>>,
    pub active_processes: AtomicU32,
    pub denied_opens: AtomicU32,
    pub cow_promotions: AtomicU64,
    pub tombstone_count: AtomicU64,
    pub blocked_hid_opens: AtomicU64,
    pub blocked_net_flows: AtomicU64,
}

#[derive(Clone, Copy)]
pub struct PidEntry {
    pub pid: u32,
    pub _creation_time: u64,
    pub box_id: [u8; 16],
}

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
        self.with_shared(|t| t.pids.iter().find(|p| p.pid == pid).map(|p| p.box_id))
    }

    /// Evaluates a canonical NT path against `pid`'s compiled policy blob.
    pub fn lookup_path_for_pid(&self, pid: u32, path: &CanonicalNtPath) -> Option<MountResolution> {
        self.with_shared(|t| {
            let pid_entry = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pid_entry.box_id)?;
            let view = PolicyBlobView::parse(&bx.policy_blob).ok()?;
            Some(lookup_view(view, path))
        })
    }

    /// Increments `denied_opens` for the box owning `pid`.
    pub fn record_denied_open(&self, pid: u32) {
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
        self.with_shared(|t| {
            let pe = t.pids.iter().find(|p| p.pid == pid)?;
            let bx = t.boxes.iter().find(|b| b.box_id == pe.box_id)?;
            Some(bx.network_mode)
        })
    }

    /// Increments `blocked_net_flows` for the box owning `pid`.
    pub fn record_blocked_net(&self, pid: u32) {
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
        self.with_shared(|t| {
            if let Some(pe) = t.pids.iter().find(|p| p.pid == pid)
                && let Some(bx) = t.boxes.iter().find(|b| b.box_id == pe.box_id)
            {
                bx.blocked_hid_opens.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// Registers a newly suspended root process and its validated mount policy.
    pub fn register_box(
        &self,
        box_id: [u8; 16],
        root_pid: u32,
        creation_time: u64,
        network_mode: NetworkMode,
        tier_mode: TierMode,
        policy_blob: Vec<u8>,
    ) -> NtStatus {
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
                _tier_mode: tier_mode,
                policy_blob,
                hid_allowlist: Vec::new(),
                active_processes: AtomicU32::new(1),
                denied_opens: AtomicU32::new(0),
                cow_promotions: AtomicU64::new(0),
                tombstone_count: AtomicU64::new(0),
                blocked_hid_opens: AtomicU64::new(0),
                blocked_net_flows: AtomicU64::new(0),
            });
            t.pids.push(PidEntry {
                pid: root_pid,
                _creation_time: creation_time,
                box_id,
            });
            STATUS_SUCCESS
        })
    }

    /// Removes a box and all tracked PIDs belonging to it.
    pub fn unregister_box(&self, box_id: [u8; 16]) -> NtStatus {
        // Move owned `Vec`s out before dropping so deallocation happens cleanly
        // (our `KernelPoolAllocator` is safe at DISPATCH_LEVEL, and dropping
        // outside the spinlock minimizes lock hold time).
        let removed = self.with_exclusive(|t| {
            let Some(pos) = t.boxes.iter().position(|b| b.box_id == box_id) else {
                return None;
            };
            t.pids.retain(|p| p.box_id != box_id);
            Some(t.boxes.swap_remove(pos))
        });
        match removed {
            Some(entry) => {
                drop(entry);
                STATUS_SUCCESS
            }
            None => STATUS_OBJECT_NAME_NOT_FOUND,
        }
    }

    /// Propagates confinement from `parent_pid` to a newly spawned `child_pid`.
    pub fn attach_child_if_parent_confined(
        &self,
        parent_pid: u32,
        child_pid: u32,
        creation_time: u64,
    ) {
        self.with_exclusive(|t| {
            let Some(parent) = t.pids.iter().find(|p| p.pid == parent_pid).copied() else {
                return;
            };
            if t.pids.iter().any(|p| p.pid == child_pid) {
                return;
            }
            if t.pids.try_reserve(1).is_err() {
                return;
            }
            t.pids.push(PidEntry {
                pid: child_pid,
                _creation_time: creation_time,
                box_id: parent.box_id,
            });
            if let Some(bx) = t.boxes.iter().find(|b| b.box_id == parent.box_id) {
                bx.active_processes.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// Detaches an exiting process from the lineage table.
    pub fn detach_pid(&self, pid: u32) {
        self.with_exclusive(|t| {
            if let Some(pos) = t.pids.iter().position(|p| p.pid == pid) {
                let removed = t.pids.swap_remove(pos);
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
            let Some(bx) = t.boxes.iter_mut().find(|b| b.box_id == box_id) else {
                return None;
            };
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
        let (boxes, pids) =
            self.with_exclusive(|t| (core::mem::take(&mut t.boxes), core::mem::take(&mut t.pids)));
        drop(boxes);
        drop(pids);
    }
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

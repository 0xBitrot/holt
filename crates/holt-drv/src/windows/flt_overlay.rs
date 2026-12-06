//! `OverlayCoW` Delta stream tracking, CoW create promotion, delete dispositions,
//! intra-box renames, and cleanup-time tombstone commits.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use holt_abi::MountMode;
use holt_vfs_core::{
    CanonicalNtPath, DeltaPathMatch, canonical_nt_utf16, classify_delta_path, map_base_to_delta,
};

use super::cow::{self, PromoteOutcome};
use super::dir_enum::{base_dir_has_visible_entries, overlay_dir_has_entries};
use super::ffi::{
    ExAcquireSpinLockExclusive, ExReleaseSpinLockExclusive, FILE_DELETE_ON_CLOSE, FILE_OPEN_IF,
    FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_STANDARD_INFORMATION_CLASS, FILE_SUPERSEDE,
    FLT_POSTOP_FINISH_PROCESSING, FLT_PREOP_SUCCESS_NO_CALLBACK, FLT_PREOP_SUCCESS_WITH_CALLBACK,
    FLT_PREOP_SYNCHRONIZE, FLT_SET_CONTEXT_KEEP_IF_EXISTS, FLT_STREAM_CONTEXT,
    FLTFL_POST_OPERATION_DRAINING, FileRenameInformationHeader, FileStandardInformation,
    FltAllocateContext, FltCallbackData, FltCancelFileOpen, FltGetStreamContext,
    FltQueryInformationFile, FltRelatedObjects, FltReleaseContext, FltSetCallbackDataDirty,
    FltSetFileInformationParams, FltSetStreamContext, NON_PAGED_POOL_NX, NtStatus,
    STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_DIRECTORY_NOT_EMPTY,
    STATUS_FLT_CONTEXT_ALREADY_DEFINED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SAME_DEVICE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_REPARSE, STATUS_SUCCESS,
};
use super::flt::{
    clamp_open_if_to_open, complete_with, create_intent_fields, deny_with,
    extract_file_object_leaf, is_delete_only_open, is_write_intent, query_rename_destination,
    reparse_create,
};
use super::sparse::{self, PendingSparseResize, SparseFileState};
use super::state::{BOX_TABLE, PoolArc, reclaim_raw, try_box_raw, try_clone_u16};

pub(super) fn handle_overlay_cow_create(
    cb: &mut FltCallbackData,
    pid: u32,
    box_root_upper: &[u16],
    canonical: &CanonicalNtPath,
    base_upper: Vec<u16>,
    cow_state: (bool, bool, bool),
    is_target_dir_open: bool,
) -> i32 {
    let Some(delta_path) = map_base_to_delta(box_root_upper, canonical) else {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    };

    // Rename target-directory open (`SL_OPEN_TARGET_DIRECTORY`): `FltGetFileNameInformation`
    // strips the rename target leaf and returns only the parent directory (`canonical`).
    // Verify the target leaf path is also in `OverlayCoW` before creating Delta ancestors
    // so rejected cross-mount or invalid renames leave no phantom Delta directories.
    if is_target_dir_open {
        let leaf = extract_file_object_leaf(cb);
        let suffix = if leaf.is_empty() {
            &[b'_' as u16][..]
        } else {
            leaf.as_slice()
        };
        let Ok(target_path) = canonical.join_segment(suffix) else {
            return deny_with(cb, pid, STATUS_ACCESS_DENIED);
        };
        let Some(target_res) = BOX_TABLE.lookup_path_for_pid(pid, &target_path) else {
            return deny_with(cb, pid, STATUS_ACCESS_DENIED);
        };
        if target_res.mode != MountMode::OverlayCoW {
            return deny_with(cb, pid, STATUS_ACCESS_DENIED);
        }
        let st = cow::ensure_delta_dir_tree(box_root_upper, canonical, &delta_path);
        if st < 0 {
            return complete_with(cb, st);
        }
        let mut target_with_leaf = delta_path;
        if target_with_leaf.try_reserve(1 + suffix.len()).is_err() {
            return complete_with(cb, STATUS_ACCESS_DENIED);
        }
        target_with_leaf.push(b'\\' as u16);
        target_with_leaf.extend_from_slice(suffix);
        return reparse_create(cb, &target_with_leaf);
    }
    let (is_promoted, is_base_hidden, _is_delete_stub) = cow_state;
    let (disposition, _create_options, desired_access) = create_intent_fields(cb);

    // 1. Already promoted to Delta: reparse both reads and writes to Delta.
    if is_promoted {
        return reparse_create(cb, &delta_path);
    }

    // 2. Delete-only open: materialize a zero-byte Low-IL Delta stub so NTFS grants
    //    `DELETE` access without copying Base data or requiring host write privileges.
    if is_delete_only_open(disposition, desired_access) {
        if is_base_hidden {
            return complete_with(cb, STATUS_OBJECT_NAME_NOT_FOUND);
        }
        match cow::prepare_delete_stub(box_root_upper, canonical, &base_upper, &delta_path) {
            Ok(()) => {
                BOX_TABLE.mark_cow_delete_stub(pid, base_upper);
                return reparse_create(cb, &delta_path);
            }
            Err(st) => return complete_with(cb, st),
        }
    }

    // 3. Write/create intent (including delete-on-close with data access and
    //    `FILE_OPEN_IF` on a missing/hidden Base): promote Base -> Delta (or prepare
    //    ancestors for a new file) and reparse to Delta (`on_post_create` commits promotion).
    let open_if_missing =
        disposition == FILE_OPEN_IF && (is_base_hidden || !cow::probe_exists(&base_upper));
    if is_write_intent(cb) || open_if_missing {
        let truncate_only = matches!(
            disposition,
            FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF
        );
        match cow::promote_to_delta(
            box_root_upper,
            canonical,
            &base_upper,
            &delta_path,
            is_base_hidden,
            truncate_only,
        ) {
            Ok(PromoteOutcome::Regular) => {
                return reparse_create(cb, &delta_path);
            }
            Ok(PromoteOutcome::Sparse(bitmap)) => {
                let (Some(base_c), Some(delta_reg), Some(delta_for_state)) = (
                    try_clone_u16(&base_upper),
                    try_clone_u16(&delta_path),
                    try_clone_u16(&delta_path),
                ) else {
                    return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
                };
                let Some(sparse_state) = SparseFileState::try_new(bitmap, base_c, delta_for_state)
                else {
                    return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
                };
                let reg_st =
                    BOX_TABLE.register_sparse_promotion(pid, base_upper, delta_reg, sparse_state);
                if reg_st < 0 {
                    return complete_with(cb, reg_st);
                }
                return reparse_create(cb, &delta_path);
            }
            Err(st) => return complete_with(cb, st),
        }
    }

    // 4. Read-only open on an unpromoted Base path: hide if tombstoned, clamp any
    //    existing `FILE_OPEN_IF` to `FILE_OPEN`, else zero-copy passthrough.
    if is_base_hidden {
        return complete_with(cb, STATUS_OBJECT_NAME_NOT_FOUND);
    }
    if disposition == FILE_OPEN_IF {
        clamp_open_if_to_open(cb);
    }
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

fn defer<T>(completion_context: *mut *mut c_void, value: T) -> Result<(), T> {
    let ptr = try_box_raw(value)?;
    // SAFETY: `completion_context` is the FltMgr out-parameter of this pre-operation.
    unsafe { *completion_context = ptr };
    Ok(())
}

/// Stream-wide `FLT_STREAM_CONTEXT` tracking pending `OverlayCoW` deletes
/// and active sparse block-bitmap CoW files across all handles open on a Delta stream.
#[repr(C)]
pub struct DeltaStreamContext {
    lock: UnsafeCell<u32>,
    pending_delete: UnsafeCell<Option<PendingDelete>>,
    sparse_state: UnsafeCell<Option<PoolArc<SparseFileState>>>,
}

pub(super) struct PendingDelete {
    box_id: [u8; 16],
    base_upper: Vec<u16>,
    delta_upper: Vec<u16>,
    is_dir: bool,
}

enum SparseCreateAction {
    None,
    Attach(PoolArc<SparseFileState>),
    Truncate {
        box_id: [u8; 16],
        delta_upper: Vec<u16>,
    },
}

struct PendingPromote {
    box_id: [u8; 16],
    base_upper: Vec<u16>,
}

struct CreateCompletion {
    pending_delete: Option<PendingDelete>,
    promote: Option<PendingPromote>,
    sparse_action: SparseCreateAction,
}

static ACTIVE_STREAM_DELETES: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_SPARSE_STREAMS: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn any_pending_deletes() -> bool {
    ACTIVE_STREAM_DELETES.load(Ordering::Acquire) != 0
}

#[inline]
pub(crate) fn any_sparse_streams() -> bool {
    ACTIVE_SPARSE_STREAMS.load(Ordering::Acquire) != 0
}

impl DeltaStreamContext {
    fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        // SAFETY: `lock` is this stream context's resident `EX_SPIN_LOCK`.
        let irql = unsafe { ExAcquireSpinLockExclusive(self.lock.get()) };
        let res = f();
        // SAFETY: Releases the lock acquired above at its saved IRQL.
        unsafe { ExReleaseSpinLockExclusive(self.lock.get(), irql) };
        res
    }

    fn replace_pending_delete(&self, pending: Option<PendingDelete>) -> Option<PendingDelete> {
        self.with_lock(|| {
            let added = pending.is_some();
            // SAFETY: Protected by `self.lock`.
            let old = unsafe { core::ptr::replace(self.pending_delete.get(), pending) };
            match (old.is_some(), added) {
                (false, true) => {
                    ACTIVE_STREAM_DELETES.fetch_add(1, Ordering::AcqRel);
                }
                (true, false) => {
                    ACTIVE_STREAM_DELETES.fetch_sub(1, Ordering::AcqRel);
                }
                _ => {}
            }
            old
        })
    }

    fn replace_sparse_state(
        &self,
        sparse: Option<PoolArc<SparseFileState>>,
    ) -> Option<PoolArc<SparseFileState>> {
        self.with_lock(|| {
            let added = sparse.is_some();
            // SAFETY: Protected by `self.lock`.
            let old = unsafe { core::ptr::replace(self.sparse_state.get(), sparse) };
            match (old.is_some(), added) {
                (false, true) => {
                    ACTIVE_SPARSE_STREAMS.fetch_add(1, Ordering::AcqRel);
                }
                (true, false) => {
                    ACTIVE_SPARSE_STREAMS.fetch_sub(1, Ordering::AcqRel);
                }
                _ => {}
            }
            old
        })
    }

    pub(crate) fn get_sparse_state(&self) -> Option<PoolArc<SparseFileState>> {
        // SAFETY: Protected by `self.lock`.
        self.with_lock(|| unsafe { &*self.sparse_state.get() }.clone())
    }

    fn has_pending_delete(&self) -> bool {
        // SAFETY: Protected by `self.lock`.
        self.with_lock(|| unsafe { (*self.pending_delete.get()).is_some() })
    }

    fn clone_delta_upper_if_pending(&self) -> Option<Vec<u16>> {
        self.with_lock(|| {
            // SAFETY: Protected by `self.lock`.
            unsafe { &*self.pending_delete.get() }
                .as_ref()
                .and_then(|p| try_clone_u16(&p.delta_upper))
        })
    }

    /// Commits and pops the pending delete only once NTFS confirms at
    /// `PASSIVE_LEVEL` that the Delta entry is genuinely unlinked (not merely
    /// `STATUS_DELETE_PENDING` while another handle stays open).
    fn take_if_delta_gone(&self) -> Option<PendingDelete> {
        let delta_upper = self.clone_delta_upper_if_pending()?;
        if !cow::probe_delta_gone(&delta_upper) {
            return None;
        }
        self.replace_pending_delete(None)
    }
}

/// Cleanup callback invoked by `FltMgr` when a tracked Delta stream context is torn down.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` / `APC_LEVEL` with the context block
/// allocated via `FltAllocateContext`.
pub unsafe extern "system" fn on_stream_context_cleanup(context: *mut c_void, _context_type: u16) {
    if context.is_null() {
        return;
    }
    // SAFETY: `FltMgr` holds the last reference during cleanup; unique access is guaranteed.
    let ctx = unsafe { &*context.cast::<DeltaStreamContext>() };
    // SAFETY: No concurrent readers exist during `FltMgr` context cleanup.
    if unsafe { core::ptr::replace(ctx.pending_delete.get(), None) }.is_some() {
        ACTIVE_STREAM_DELETES.fetch_sub(1, Ordering::AcqRel);
    }
    // SAFETY: No concurrent readers exist during `FltMgr` context cleanup.
    if unsafe { core::ptr::replace(ctx.sparse_state.get(), None) }.is_some() {
        ACTIVE_SPARSE_STREAMS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct StreamContextGuard(*mut c_void);

impl StreamContextGuard {
    pub(crate) fn context(&self) -> &DeltaStreamContext {
        // SAFETY: The guard holds a FltMgr reference to a context initialized as `DeltaStreamContext`.
        unsafe { &*self.0.cast::<DeltaStreamContext>() }
    }

    fn into_raw(self) -> *mut c_void {
        let raw = self.0;
        core::mem::forget(self);
        raw
    }

    unsafe fn from_raw(raw: *mut c_void) -> Self {
        Self(raw)
    }
}

impl Drop for StreamContextGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Releases the reference acquired from `FltGetStreamContext`/`FltAllocateContext`.
            unsafe { FltReleaseContext(self.0) };
        }
    }
}

pub(crate) fn existing_stream_context(
    flt_objects: *const FltRelatedObjects,
) -> Option<StreamContextGuard> {
    if flt_objects.is_null() {
        return None;
    }
    // SAFETY: `flt_objects` is valid for the current operation callback.
    let (instance, file_object) = unsafe { ((*flt_objects).instance, (*flt_objects).file_object) };
    if instance.is_null() || file_object.is_null() {
        return None;
    }
    let mut existing: *mut c_void = null_mut();
    // SAFETY: Valid instance and file object; returned context carries a reference.
    let st = unsafe { FltGetStreamContext(instance, file_object, &mut existing) };
    (st >= 0 && !existing.is_null()).then_some(StreamContextGuard(existing))
}

fn get_or_create_stream_context(
    flt_objects: *const FltRelatedObjects,
) -> Option<StreamContextGuard> {
    if let Some(existing) = existing_stream_context(flt_objects) {
        return Some(existing);
    }
    if flt_objects.is_null() {
        return None;
    }
    // SAFETY: `flt_objects` is valid at `PASSIVE_LEVEL` / `APC_LEVEL`.
    let (filter, instance, file_object) = unsafe {
        (
            (*flt_objects).filter,
            (*flt_objects).instance,
            (*flt_objects).file_object,
        )
    };
    if filter.is_null() || instance.is_null() || file_object.is_null() {
        return None;
    }
    let mut created: *mut c_void = null_mut();
    // SAFETY: Allocates non-executable (`NON_PAGED_POOL_NX`) stream context.
    let alloc_st = unsafe {
        FltAllocateContext(
            filter,
            FLT_STREAM_CONTEXT,
            size_of::<DeltaStreamContext>(),
            NON_PAGED_POOL_NX,
            &mut created,
        )
    };
    if alloc_st < 0 || created.is_null() {
        return None;
    }
    // SAFETY: Newly allocated context is uniquely owned before publishing.
    unsafe {
        core::ptr::write(
            created.cast::<DeltaStreamContext>(),
            DeltaStreamContext {
                lock: UnsafeCell::new(0),
                pending_delete: UnsafeCell::new(None),
                sparse_state: UnsafeCell::new(None),
            },
        );
    }
    let mut old: *mut c_void = null_mut();
    // SAFETY: Attaches `created` to the stream (FCB); keeps any existing context on race.
    let set_st = unsafe {
        FltSetStreamContext(
            instance,
            file_object,
            FLT_SET_CONTEXT_KEEP_IF_EXISTS,
            created,
            &mut old,
        )
    };
    if set_st == STATUS_FLT_CONTEXT_ALREADY_DEFINED && !old.is_null() {
        // SAFETY: Drops our unpublished allocation; `old` holds its own reference.
        unsafe { FltReleaseContext(created) };
        return Some(StreamContextGuard(old));
    }
    if set_st < 0 {
        // SAFETY: Releases our allocation reference on attach failure.
        unsafe { FltReleaseContext(created) };
        return None;
    }
    Some(StreamContextGuard(created))
}

/// Work carried from `PreSetInformation` to `PostSetInformation` and applied
/// only once the file system reports the operation succeeded.
enum SetInfoCompletion {
    Rename {
        pid: u32,
        src_base_upper: Vec<u16>,
        dst_base_upper: Vec<u16>,
        src_delta: Vec<u16>,
        dst_delta: Vec<u16>,
        is_dir: bool,
    },
    SetDisposition {
        stream_ctx: StreamContextGuard,
        pending: PendingDelete,
    },
    ClearDisposition {
        stream_ctx: StreamContextGuard,
    },
    SparseResize(PendingSparseResize),
}

pub(super) fn defer_sparse_resize(
    cb: &mut FltCallbackData,
    completion_context: *mut *mut c_void,
    pending: PendingSparseResize,
) -> i32 {
    if defer(completion_context, SetInfoCompletion::SparseResize(pending)).is_err() {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
    }
    FLT_PREOP_SYNCHRONIZE
}

/// `IRP_MJ_SET_INFORMATION` post-operation callback applying a
/// [`SetInfoCompletion`] after the file system completed the operation.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` for `Rename` and `SparseResize`
/// (both return `FLT_PREOP_SYNCHRONIZE`) and at IRQL <= `DISPATCH_LEVEL` for
/// `SetDisposition`/`ClearDisposition`, only for operations with a
/// `completion_context` produced by `defer::<SetInfoCompletion>`.
pub unsafe extern "system" fn on_post_set_information(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut c_void,
    flags: u32,
) -> i32 {
    if completion_context.is_null() {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    // SAFETY: Produced by `defer::<SetInfoCompletion>` and handed to exactly
    // one post-operation call.
    let work = unsafe { reclaim_raw::<SetInfoCompletion>(completion_context) };
    // SAFETY: `data` is valid for the duration of the post-operation callback.
    let succeeded = !data.is_null() && unsafe { (*data).io_status.status } >= 0;
    if !succeeded || (flags & FLTFL_POST_OPERATION_DRAINING) != 0 {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    match work {
        SetInfoCompletion::Rename {
            pid,
            src_base_upper,
            dst_base_upper,
            src_delta,
            dst_delta,
            is_dir,
        } => {
            BOX_TABLE.rekey_sparse_delta(pid, &src_delta, dst_delta, is_dir);
            BOX_TABLE.commit_cow_rename(pid, &src_base_upper, dst_base_upper, is_dir);
        }
        SetInfoCompletion::SetDisposition {
            stream_ctx,
            pending,
        } => drop(stream_ctx.context().replace_pending_delete(Some(pending))),
        SetInfoCompletion::ClearDisposition { stream_ctx } => {
            drop(stream_ctx.context().replace_pending_delete(None))
        }
        SetInfoCompletion::SparseResize(pending) => {
            sparse::finish_post_set_size(flt_objects, pending)
        }
    }
    FLT_POSTOP_FINISH_PROCESSING
}

/// `IRP_MJ_CREATE` post-operation callback attaching delete-on-close tracking
/// and/or sparse block-bitmap CoW state to the opened Delta stream.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL`, only for creates whose
/// pre-operation returned `FLT_PREOP_SUCCESS_WITH_CALLBACK` with a
/// `completion_context` produced by `defer::<CreateCompletion>`.
pub unsafe extern "system" fn on_post_create(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut c_void,
    flags: u32,
) -> i32 {
    if completion_context.is_null() {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    // SAFETY: Produced by `defer::<CreateCompletion>` and handed to one post-create call.
    let work = unsafe { reclaim_raw::<CreateCompletion>(completion_context) };
    if data.is_null() || (flags & FLTFL_POST_OPERATION_DRAINING) != 0 {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    // SAFETY: `data` is valid for the duration of the post-operation callback.
    let cb = unsafe { &mut *data };
    if cb.io_status.status < 0 || cb.io_status.status == STATUS_REPARSE {
        return FLT_POSTOP_FINISH_PROCESSING;
    }

    if let SparseCreateAction::Truncate {
        box_id,
        delta_upper,
    } = &work.sparse_action
    {
        if let Some(removed) = BOX_TABLE.remove_sparse_for_delta(*box_id, delta_upper) {
            removed.truncate_to_zero();
        }
        if let Some(ctx) = existing_stream_context(flt_objects)
            && let Some(old_sparse) = ctx.context().replace_sparse_state(None)
        {
            old_sparse.truncate_to_zero();
        }
    }

    let need_is_dir = work.pending_delete.is_some() || work.promote.is_some();
    let queried_is_dir = if need_is_dir {
        match file_object_is_dir(flt_objects) {
            Ok(is_dir) => Some(is_dir),
            Err(_) => {
                // SAFETY: `flt_objects` is valid in post-create; fail-safe cancel.
                unsafe { FltCancelFileOpen((*flt_objects).instance, (*flt_objects).file_object) };
                cb.io_status.status = STATUS_INSUFFICIENT_RESOURCES;
                cb.io_status.information = 0;
                return FLT_POSTOP_FINISH_PROCESSING;
            }
        }
    } else {
        None
    };

    let need_ctx = work.pending_delete.is_some()
        || matches!(work.sparse_action, SparseCreateAction::Attach(_));
    if need_ctx {
        let mut pending = work.pending_delete;
        if let Some(ref mut p) = pending {
            p.is_dir = queried_is_dir.unwrap_or(false);
        }
        let Some(stream_ctx) = get_or_create_stream_context(flt_objects) else {
            // SAFETY: `flt_objects` is valid in post-create; cancelling a successful
            // create at PASSIVE_LEVEL is the documented way to fail it.
            unsafe { FltCancelFileOpen((*flt_objects).instance, (*flt_objects).file_object) };
            cb.io_status.status = STATUS_INSUFFICIENT_RESOURCES;
            cb.io_status.information = 0;
            return FLT_POSTOP_FINISH_PROCESSING;
        };

        if let Some(p) = pending {
            drop(stream_ctx.context().replace_pending_delete(Some(p)));
        }
        if let SparseCreateAction::Attach(sparse_state) = work.sparse_action {
            drop(
                stream_ctx
                    .context()
                    .replace_sparse_state(Some(sparse_state)),
            );
        }
    }

    if let Some(prom) = work.promote {
        BOX_TABLE.mark_cow_promoted_in_box(
            prom.box_id,
            prom.base_upper,
            queried_is_dir.unwrap_or(false),
        );
    }
    FLT_POSTOP_FINISH_PROCESSING
}

/// `IRP_MJ_CLEANUP` pre-operation callback selecting Delta streams that carry a
/// pending `OverlayCoW` delete.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_cleanup(
    _data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut *mut c_void,
) -> i32 {
    if !any_pending_deletes() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let Some(stream_ctx) = existing_stream_context(flt_objects) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    if !stream_ctx.context().has_pending_delete() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `completion_context` is this pre-operation's out-parameter; reclaimed in `on_post_cleanup`.
    unsafe { *completion_context = stream_ctx.into_raw() };
    // The post-operation probes NTFS at PASSIVE_LEVEL to distinguish an unlinked
    // stream from `STATUS_DELETE_PENDING` while another handle stays open.
    FLT_PREOP_SYNCHRONIZE
}

/// `IRP_MJ_CLEANUP` post-operation callback committing the tombstone only once
/// NTFS confirms the Delta entry is genuinely gone from disk.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` in the originating thread (the
/// pre-operation returned `FLT_PREOP_SYNCHRONIZE`), with a
/// `completion_context` produced by `on_pre_cleanup`.
pub unsafe extern "system" fn on_post_cleanup(
    _data: *mut FltCallbackData,
    _flt_objects: *const FltRelatedObjects,
    completion_context: *mut c_void,
    flags: u32,
) -> i32 {
    if completion_context.is_null() {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    // SAFETY: Produced by `StreamContextGuard::into_raw` in `on_pre_cleanup`.
    let stream_ctx = unsafe { StreamContextGuard::from_raw(completion_context) };
    if (flags & FLTFL_POST_OPERATION_DRAINING) != 0 {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    let Some(pending) = stream_ctx.context().take_if_delta_gone() else {
        return FLT_POSTOP_FINISH_PROCESSING;
    };
    BOX_TABLE.remove_sparse_for_delta(pending.box_id, &pending.delta_upper);
    // A directory that still has visible entries was not really deleted:
    // NTFS only removed an empty Delta copy (or Base gained a child after the
    // disposition was checked), so its Base contents must stay visible.
    if pending.is_dir && dir_still_has_entries(pending.box_id, &pending.base_upper) {
        BOX_TABLE.forget_cow_promotion_in_box(pending.box_id, &pending.base_upper);
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    BOX_TABLE.mark_cow_tombstone_in_box(pending.box_id, pending.base_upper);
    FLT_POSTOP_FINISH_PROCESSING
}

fn dir_still_has_entries(box_id: [u8; 16], base_upper: &[u16]) -> bool {
    base_dir_has_visible_entries(box_id, base_upper).unwrap_or(true)
}

fn file_object_is_dir(flt_objects: *const FltRelatedObjects) -> Result<bool, NtStatus> {
    if flt_objects.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut info: FileStandardInformation = unsafe { core::mem::zeroed() };
    // SAFETY: PASSIVE_LEVEL query on the operation's file object; `info` is resident.
    let st = unsafe {
        FltQueryInformationFile(
            (*flt_objects).instance,
            (*flt_objects).file_object,
            (&mut info as *mut FileStandardInformation).cast(),
            core::mem::size_of::<FileStandardInformation>() as u32,
            FILE_STANDARD_INFORMATION_CLASS,
            null_mut(),
        )
    };
    if st < 0 {
        Err(st)
    } else {
        Ok(info.directory != 0)
    }
}

pub(super) fn track_delta_open(
    cb: &mut FltCallbackData,
    completion_context: *mut *mut c_void,
    pid: u32,
    box_id: [u8; 16],
    base_upper: Vec<u16>,
    delta_upper: Vec<u16>,
) -> i32 {
    let (disposition, create_options, desired_access) = create_intent_fields(cb);
    let is_truncating = matches!(
        disposition,
        FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF
    );
    let (is_promoted, _, _) = BOX_TABLE
        .cow_state_for_pid(pid, &base_upper)
        .unwrap_or((false, false, false));
    let may_create_or_write = disposition == FILE_OPEN_IF || is_write_intent(cb);
    let promote =
        if !is_promoted && !is_delete_only_open(disposition, desired_access) && may_create_or_write
        {
            let Some(base_clone) = try_clone_u16(&base_upper) else {
                return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
            };
            Some(PendingPromote {
                box_id,
                base_upper: base_clone,
            })
        } else {
            None
        };

    let sparse_action = if is_truncating {
        let Some(delta_clone) = try_clone_u16(&delta_upper) else {
            return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
        };
        SparseCreateAction::Truncate {
            box_id,
            delta_upper: delta_clone,
        }
    } else if let Some(sparse_state) = BOX_TABLE.lookup_sparse_for_pid(pid, &delta_upper) {
        SparseCreateAction::Attach(sparse_state)
    } else {
        SparseCreateAction::None
    };

    let pending_delete = if (create_options & FILE_DELETE_ON_CLOSE) != 0 {
        Some(PendingDelete {
            box_id,
            base_upper,
            delta_upper,
            is_dir: false,
        })
    } else {
        None
    };

    if pending_delete.is_none()
        && promote.is_none()
        && matches!(sparse_action, SparseCreateAction::None)
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    let work = CreateCompletion {
        pending_delete,
        promote,
        sparse_action,
    };
    if defer(completion_context, work).is_err() {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
    }
    FLT_PREOP_SUCCESS_WITH_CALLBACK
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_overlay_disposition(
    cb: &mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut *mut c_void,
    box_id: [u8; 16],
    box_root_upper: &[u16],
    is_in_delta: bool,
    delta_upper: Option<Vec<u16>>,
    base_upper: Vec<u16>,
    deleting: bool,
) -> i32 {
    if !deleting {
        if !is_in_delta {
            return complete_with(cb, STATUS_SUCCESS);
        }
        if any_pending_deletes()
            && let Some(stream_ctx) = existing_stream_context(flt_objects)
        {
            return match defer(
                completion_context,
                SetInfoCompletion::ClearDisposition { stream_ctx },
            ) {
                Ok(()) => FLT_PREOP_SUCCESS_WITH_CALLBACK,
                Err(_) => complete_with(cb, STATUS_INSUFFICIENT_RESOURCES),
            };
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // Every open with `DELETE` access is reparsed into Delta, so a handle on
    // the Base entry never holds it; NTFS would refuse the delete, and the
    // host file must never be deleted.
    if !is_in_delta {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    }
    let Some(delta_upper) = delta_upper else {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
    };
    let is_dir = match file_object_is_dir(flt_objects) {
        Ok(is_dir) => is_dir,
        Err(st) => return complete_with(cb, st),
    };
    if is_dir {
        match overlay_dir_has_entries(box_id, box_root_upper, &base_upper) {
            Ok(false) => {}
            Ok(true) => return complete_with(cb, STATUS_DIRECTORY_NOT_EMPTY),
            Err(st) => return complete_with(cb, st),
        }
    }
    let Some(stream_ctx) = get_or_create_stream_context(flt_objects) else {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
    };
    let pending = PendingDelete {
        box_id,
        base_upper,
        delta_upper,
        is_dir,
    };
    match defer(
        completion_context,
        SetInfoCompletion::SetDisposition {
            stream_ctx,
            pending,
        },
    ) {
        Ok(()) => FLT_PREOP_SUCCESS_WITH_CALLBACK,
        Err(_) => complete_with(cb, STATUS_INSUFFICIENT_RESOURCES),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_pre_rename(
    cb: &mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut *mut c_void,
    set_params: &FltSetFileInformationParams,
    pid: u32,
    box_root_upper: &[u16],
    src_mode: MountMode,
    is_in_delta: bool,
    src_base_path: &CanonicalNtPath,
    src_base_upper: Vec<u16>,
) -> i32 {
    if src_mode == MountMode::Deny || src_mode == MountMode::ReadOnly {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    }

    let Some((dst_canonical, leaf)) = query_rename_destination(cb, flt_objects, set_params) else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };

    let dst_base_path = match classify_delta_path(&dst_canonical, box_root_upper) {
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: Some(base_u),
        } => match CanonicalNtPath::parse_utf16(&base_u) {
            Ok(p) => p,
            Err(_) => return complete_with(cb, STATUS_ACCESS_DENIED),
        },
        DeltaPathMatch::OtherBoxDelta
        | DeltaPathMatch::OwnBoxDelta {
            base_canonical: None,
        } => return deny_with(cb, pid, STATUS_ACCESS_DENIED),
        DeltaPathMatch::NotInDelta => dst_canonical,
    };

    let Some(dst_res) = BOX_TABLE.lookup_path_for_pid(pid, &dst_base_path) else {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    };

    if dst_res.mode != src_mode {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    }

    if src_mode == MountMode::DirectRw {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if !is_in_delta {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    }

    let (_src_promoted, _src_hidden, src_is_stub) = BOX_TABLE
        .cow_state_for_pid(pid, &src_base_upper)
        .unwrap_or((false, false, false));
    let Some(dst_base_upper) = canonical_nt_utf16(&dst_base_path) else {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    };
    let Some(src_delta) = map_base_to_delta(box_root_upper, src_base_path) else {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
    };
    let is_dir = match file_object_is_dir(flt_objects) {
        Ok(is_dir) => is_dir,
        Err(st) => return complete_with(cb, st),
    };
    let same_key = src_base_upper == dst_base_upper;

    if is_dir && !same_key {
        let base_visible = |key: &[u16]| {
            cow::probe_is_dir(key) == Some(true) && BOX_TABLE.cow_base_content_visible(pid, key)
        };
        if base_visible(&src_base_upper) || base_visible(&dst_base_upper) {
            return complete_with(cb, STATUS_NOT_SAME_DEVICE);
        }
    }

    if dst_base_path.relative_segments().is_empty() {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    }
    let name_offset = offset_of!(FileRenameInformationHeader, file_name);
    let Some(leaf_bytes) = leaf.len().checked_mul(2) else {
        return complete_with(cb, STATUS_INVALID_PARAMETER);
    };
    let Some(needed_len) = name_offset.checked_add(leaf_bytes) else {
        return complete_with(cb, STATUS_INVALID_PARAMETER);
    };
    if set_params.info_buffer.is_null() || needed_len > set_params.length as usize {
        return complete_with(cb, STATUS_BUFFER_TOO_SMALL);
    }

    if src_is_stub
        && !is_dir
        && let Err(st) = cow::populate_delta_stub(&src_base_upper, &src_delta)
    {
        return complete_with(cb, st);
    }

    let Some(dst_delta) = map_base_to_delta(box_root_upper, &dst_base_path) else {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
    };
    let work = SetInfoCompletion::Rename {
        pid,
        src_base_upper,
        dst_base_upper,
        src_delta,
        dst_delta,
        is_dir,
    };
    if defer(completion_context, work).is_err() {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
    }

    // SAFETY: `info_buffer` is writable kernel buffer allocated by I/O Manager
    // for `set_params.length >= name_offset + leaf_bytes` bytes.
    unsafe {
        let hdr = &mut *set_params.info_buffer.cast::<FileRenameInformationHeader>();
        hdr.root_directory = null_mut();
        hdr.file_name_length = leaf_bytes as u32;
        let dst_ptr = set_params
            .info_buffer
            .cast::<u8>()
            .add(name_offset)
            .cast::<u16>();
        core::ptr::copy_nonoverlapping(leaf.as_ptr(), dst_ptr, leaf.len());
        FltSetCallbackDataDirty(cb as *mut FltCallbackData);
    }

    // `on_post_set_information` commits via `BOX_TABLE.commit_cow_rename` -> `META.LOG` (`PASSIVE_LEVEL`).
    FLT_PREOP_SYNCHRONIZE
}

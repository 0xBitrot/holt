//! Ring 0 `IRP_MJ_DIRECTORY_CONTROL` (`IRP_MN_QUERY_DIRECTORY`) merged and
//! policy-filtered view synthesis for `OverlayCoW` and `ReadOnly` directories.
//!
//! Attaches a per-handle `FLT_STREAMHANDLE_CONTEXT` holding a stateful
//! [`DirEnumCursor`] so Base and Delta directory contents are merged once per
//! scan (hiding `Deny` children, tombstones, and opaque Base subtrees while
//! deduplicating Delta over Base with NT `$UpCase` equivalence) and paginated
//! cleanly across repeated `FindNextFileW` calls.

use alloc::alloc::alloc;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null, null_mut, slice_from_raw_parts, slice_from_raw_parts_mut};

use holt_abi::{MountMode, PolicyBlobView, PolicyNode};
use holt_vfs_core::{
    CanonicalNtPath, DeltaPathMatch, DirEntry, DirEnumCursor, DirInfoClass, QueryDirError,
    canonical_nt_utf16, classify_delta_path, map_base_to_delta, parse_dir_buffer, try_fold_utf16,
};

use super::ffi::{
    ExAcquireSpinLockExclusive, ExReleaseSpinLockExclusive, FILE_ATTRIBUTE_DIRECTORY,
    FILE_DIRECTORY_FILE, FILE_GENERIC_READ, FILE_OPEN, FILE_SHARE_VALID_FLAGS,
    FILE_SYNCHRONOUS_IO_NONALERT, FLT_PREOP_COMPLETE, FLT_PREOP_SUCCESS_NO_CALLBACK,
    FLT_SET_CONTEXT_KEEP_IF_EXISTS, FLT_STREAMHANDLE_CONTEXT, FltAllocateContext, FltCallbackData,
    FltGetStreamHandleContext, FltLockUserBuffer, FltQueryDirectoryParams, FltRelatedObjects,
    FltReleaseContext, FltSetStreamHandleContext, IRP_MN_QUERY_DIRECTORY, IoStatusBlock,
    MDL_MAPPED_TO_SYSTEM_VA, MDL_SOURCE_IS_NONPAGED_POOL, MM_CACHED, Mdl,
    MmMapLockedPagesSpecifyCache, NON_PAGED_POOL_NX, NORMAL_PAGE_PRIORITY_NO_EXECUTE, NtStatus,
    OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, ObjectAttributes, PsGetCurrentProcessId,
    SL_RESTART_SCAN, SL_RETURN_SINGLE_ENTRY, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_FLT_CONTEXT_ALREADY_DEFINED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SUCCESS, STATUS_UNEXPECTED_IO_ERROR, SYNCHRONIZE,
    UnicodeString, ZwClose, ZwCreateFile, ZwQueryDirectoryFile,
};
use super::flt::query_canonical_path;
use super::state::BOX_TABLE;

const SCAN_CHUNK_BYTES: usize = 32 * 1024;
const FILE_ID_BOTH_DIR_INFO_NT_CLASS: u32 = 37;

/// Per-handle `FLT_STREAMHANDLE_CONTEXT` storing the merged directory cursor.
#[repr(C)]
pub struct DirStreamHandleContext {
    lock: UnsafeCell<u32>,
    cursor: UnsafeCell<*mut DirEnumCursor>,
    emitted_any: UnsafeCell<bool>,
}

/// Cleanup callback invoked by `FltMgr` when the directory handle closes or
/// the minifilter unloads, guaranteeing zero leaked cursor allocations.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` / `APC_LEVEL` with the context block
/// allocated via `FltAllocateContext`.
pub unsafe extern "system" fn on_context_cleanup(context: *mut c_void, _context_type: u16) {
    if context.is_null() {
        return;
    }
    // SAFETY: `FltMgr` holds the last reference during cleanup; unique access is guaranteed.
    let ctx = unsafe { &*(context.cast::<DirStreamHandleContext>()) };
    // SAFETY: No concurrent readers exist during `FltMgr` context cleanup.
    let ptr = unsafe { core::ptr::replace(ctx.cursor.get(), null_mut()) };
    if !ptr.is_null() {
        // SAFETY: `ptr` was created with `Box::into_raw` using `KernelPoolAllocator`.
        unsafe { drop(Box::from_raw(ptr)) };
    }
}

/// A referenced stream-handle context, released on drop.
struct FltContextGuard(*mut c_void);

impl Drop for FltContextGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Releases the exact reference acquired from `FltAllocateContext`
            // or `FltGetStreamHandleContext`.
            unsafe { FltReleaseContext(self.0) };
        }
    }
}

struct KernelDirHandle(*mut c_void);

impl Drop for KernelDirHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` at PASSIVE_LEVEL.
            unsafe { ZwClose(self.0) };
        }
    }
}

/// `IRP_MJ_DIRECTORY_CONTROL` pre-operation callback.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_directory_control(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() || flt_objects.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for `PreDirectoryControl`.
    let cb = unsafe { &mut *data };
    if cb.requestor_mode == 0 || cb.iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `cb.iopb` is non-null.
    let minor = unsafe { (*cb.iopb).minor_function };
    if minor != IRP_MN_QUERY_DIRECTORY {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Fast-path exit for non-sandboxed host processes.
    // SAFETY: Callable at PASSIVE_LEVEL.
    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let box_root_upper = match BOX_TABLE.with_box_for_pid(pid, |bx| {
        let mut root = Vec::new();
        root.try_reserve_exact(bx.box_root_upper.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        root.extend_from_slice(&bx.box_root_upper);
        Ok(root)
    }) {
        None => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        Some(Err(st)) => return complete_with(cb, st, 0),
        Some(Ok(root)) => root,
    };

    let Some(canonical) = query_canonical_path(data) else {
        return complete_with(cb, STATUS_ACCESS_DENIED, 0);
    };

    // Unwrap Delta handle back to its logical Base directory path.
    let (base_dir_path, base_dir_upper) = match classify_delta_path(&canonical, &box_root_upper) {
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: Some(base_u),
        } => {
            let Ok(parsed) = CanonicalNtPath::parse_utf16(&base_u) else {
                return complete_with(cb, STATUS_ACCESS_DENIED, 0);
            };
            (parsed, base_u)
        }
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: None,
        } => return complete_with(cb, STATUS_ACCESS_DENIED, 0),
        DeltaPathMatch::OtherBoxDelta => {
            return complete_with(cb, STATUS_OBJECT_NAME_NOT_FOUND, 0);
        }
        DeltaPathMatch::NotInDelta => {
            let Some(u) = canonical_nt_utf16(&canonical) else {
                return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES, 0);
            };
            (canonical, u)
        }
    };

    let Some((mode, readonly_has_denied)) = BOX_TABLE
        .with_box_for_pid(pid, |bx| {
            let view = PolicyBlobView::parse_trusted(&bx.policy_blob)?;
            let (mode, dir_node) = resolve_dir_policy(view, &base_dir_path)?;
            let has_denied = mode == MountMode::ReadOnly && has_denied_child(view, dir_node);
            Some((mode, has_denied))
        })
        .flatten()
    else {
        return complete_with(cb, STATUS_ACCESS_DENIED, 0);
    };
    let is_cow = match mode {
        MountMode::Deny => return complete_with(cb, STATUS_OBJECT_NAME_NOT_FOUND, 0),
        MountMode::OverlayCoW => true,
        MountMode::ReadOnly if readonly_has_denied => false,
        MountMode::ReadOnly | MountMode::DirectRw => return FLT_PREOP_SUCCESS_NO_CALLBACK,
    };

    // SAFETY: `cb.iopb` holds `FLT_PARAMETERS.DirectoryControl.QueryDirectory` at `create_params` offset.
    let qd = unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltQueryDirectoryParams) };
    let Some(info_class) = DirInfoClass::from_nt_class(qd.file_information_class) else {
        return complete_with(cb, STATUS_INVALID_PARAMETER, 0);
    };
    if qd.length == 0 {
        return complete_with(cb, STATUS_BUFFER_OVERFLOW, 0);
    }

    // SAFETY: `cb.iopb` is non-null.
    let op_flags = unsafe { (*cb.iopb).operation_flags };
    let restart_scan = (op_flags & SL_RESTART_SCAN) != 0;
    let return_single = (op_flags & SL_RETURN_SINGLE_ENTRY) != 0;

    // Extract optional wildcard pattern from `FileName`.
    let pattern: Option<Vec<u16>> = if !qd.file_name.is_null() {
        // SAFETY: `qd.file_name` is a kernel-captured `PUNICODE_STRING` from I/O Manager.
        let us = unsafe { *qd.file_name };
        let len = (us.length / 2) as usize;
        if !us.buffer.is_null() && len > 0 {
            // SAFETY: `us.buffer` points to `len` resident UTF-16 units.
            let slice = unsafe { &*slice_from_raw_parts(us.buffer, len) };
            let mut v = Vec::new();
            if v.try_reserve_exact(len).is_err() {
                return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES, 0);
            }
            v.extend_from_slice(slice);
            Some(v)
        } else {
            None
        }
    } else {
        None
    };

    // Acquire or initialize the per-handle `DirStreamHandleContext`.
    let Some(ctx_guard) = get_or_create_context(flt_objects) else {
        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES, 0);
    };
    // SAFETY: `ctx_guard.0` is a valid pinned `DirStreamHandleContext`.
    let ctx = unsafe { &*(ctx_guard.0.cast::<DirStreamHandleContext>()) };

    let need_build = {
        // SAFETY: Resident non-paged spinlock inside `FltStreamHandleContext`.
        let irql = unsafe { ExAcquireSpinLockExclusive(ctx.lock.get()) };
        // SAFETY: Spinlock held exclusively.
        let empty = unsafe { (*ctx.cursor.get()).is_null() };
        // SAFETY: Releases spinlock at saved IRQL.
        unsafe { ExReleaseSpinLockExclusive(ctx.lock.get(), irql) };
        empty || restart_scan
    };

    if need_build {
        let delta_dir = if is_cow {
            let Some(d) = map_base_to_delta(&box_root_upper, &base_dir_path) else {
                return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES, 0);
            };
            Some(d)
        } else {
            None
        };
        let built = match build_merged_cursor(
            pid,
            &base_dir_path,
            &base_dir_upper,
            delta_dir.as_deref(),
            pattern.as_deref(),
        ) {
            Ok(cursor) => cursor,
            Err(st) => return complete_with(cb, st, 0),
        };
        let Some(boxed) = try_box_raw(built) else {
            return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES, 0);
        };
        // SAFETY: Exclusive spinlock swap of cursor pointer; old cursor freed outside lock.
        let old_ptr = {
            let irql = unsafe { ExAcquireSpinLockExclusive(ctx.lock.get()) };
            let prev = unsafe { core::ptr::replace(ctx.cursor.get(), boxed) };
            unsafe { *ctx.emitted_any.get() = false };
            unsafe { ExReleaseSpinLockExclusive(ctx.lock.get(), irql) };
            prev
        };
        if !old_ptr.is_null() {
            // SAFETY: `old_ptr` was allocated via `try_box_raw` using the global allocator.
            unsafe { drop(Box::from_raw(old_ptr)) };
        }
    }

    // Lock and map the caller's output buffer safely.
    let Some(out_ptr) = map_output_buffer(data, cb) else {
        return complete_with(cb, STATUS_BUFFER_OVERFLOW, 0);
    };
    // SAFETY: `out_ptr` is mapped for `qd.length` bytes via `FltLockUserBuffer` / MDL.
    let out_slice = unsafe { &mut *slice_from_raw_parts_mut(out_ptr, qd.length as usize) };

    // Pack the next page from the cursor under lock.
    let (status, bytes_written) = {
        // SAFETY: Resident non-paged spinlock.
        let irql = unsafe { ExAcquireSpinLockExclusive(ctx.lock.get()) };
        // SAFETY: Spinlock held exclusively.
        let cur_ptr = unsafe { *ctx.cursor.get() };
        let res = if cur_ptr.is_null() {
            (STATUS_NO_MORE_FILES, 0usize)
        } else {
            // SAFETY: Non-null cursor owned by `ctx` while lock is held.
            let cursor = unsafe { &mut *cur_ptr };
            let emitted_any = unsafe { &mut *ctx.emitted_any.get() };
            match cursor.next_page(info_class, out_slice, false, return_single) {
                Ok(pack) if pack.entries_written > 0 => {
                    *emitted_any = true;
                    (STATUS_SUCCESS, pack.bytes_written)
                }
                Ok(_) => {
                    let st = if *emitted_any {
                        STATUS_NO_MORE_FILES
                    } else {
                        STATUS_NO_SUCH_FILE
                    };
                    (st, 0)
                }
                Err(QueryDirError::BufferTooSmall) => (STATUS_BUFFER_OVERFLOW, 0),
                Err(QueryDirError::OutOfMemory) => (STATUS_INSUFFICIENT_RESOURCES, 0),
                Err(_) => (STATUS_NO_MORE_FILES, 0),
            }
        };
        // SAFETY: Releases spinlock at saved IRQL.
        unsafe { ExReleaseSpinLockExclusive(ctx.lock.get(), irql) };
        res
    };

    complete_with(cb, status, bytes_written)
}

#[inline]
fn complete_with(cb: &mut FltCallbackData, status: NtStatus, information: usize) -> i32 {
    cb.io_status.status = status;
    cb.io_status.information = information;
    FLT_PREOP_COMPLETE
}

fn try_box_raw<T>(value: T) -> Option<*mut T> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        return Some(Box::into_raw(Box::new(value)));
    }
    // SAFETY: `layout.size() > 0`; `KernelPoolAllocator` returns null on OOM.
    let raw = unsafe { alloc(layout) }.cast::<T>();
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is uniquely owned, aligned for `T`, and valid for `layout`.
    unsafe { raw.write(value) };
    Some(raw)
}

/// Returns this handle's context, attaching a new one if needed.
/// Callable at IRQL <= `APC_LEVEL`.
fn get_or_create_context(flt_objects: *const FltRelatedObjects) -> Option<FltContextGuard> {
    // SAFETY: `flt_objects` is valid in `PreDirectoryControl`.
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

    let mut existing: *mut c_void = null_mut();
    // SAFETY: PASSIVE_LEVEL with valid instance and file object.
    let st = unsafe { FltGetStreamHandleContext(instance, file_object, &mut existing) };
    if st >= 0 && !existing.is_null() {
        return Some(FltContextGuard(existing));
    }

    let mut created: *mut c_void = null_mut();
    // SAFETY: Allocates non-executable (`NON_PAGED_POOL_NX`) stream-handle context.
    let alloc_st = unsafe {
        FltAllocateContext(
            filter,
            FLT_STREAMHANDLE_CONTEXT,
            size_of::<DirStreamHandleContext>(),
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
            created.cast::<DirStreamHandleContext>(),
            DirStreamHandleContext {
                lock: UnsafeCell::new(0),
                cursor: UnsafeCell::new(null_mut()),
                emitted_any: UnsafeCell::new(false),
            },
        );
    }

    let mut old: *mut c_void = null_mut();
    // SAFETY: Attaches `created` to `file_object`; `FltMgr` takes its own reference.
    // Keeping an existing context means a concurrent attach never discards a
    // cursor or pending delete already stored on this handle.
    let set_st = unsafe {
        FltSetStreamHandleContext(
            instance,
            file_object,
            FLT_SET_CONTEXT_KEEP_IF_EXISTS,
            created,
            &mut old,
        )
    };
    if set_st == STATUS_FLT_CONTEXT_ALREADY_DEFINED && !old.is_null() {
        // SAFETY: Drops our unpublished allocation; `old` is the referenced existing context.
        unsafe { FltReleaseContext(created) };
        return Some(FltContextGuard(old));
    }
    if set_st < 0 {
        // SAFETY: Releases our allocation reference on attach failure.
        unsafe { FltReleaseContext(created) };
        return None;
    }
    Some(FltContextGuard(created))
}

fn map_output_buffer(data: *mut FltCallbackData, cb: &mut FltCallbackData) -> Option<*mut u8> {
    // SAFETY: `cb.iopb` holds `FltQueryDirectoryParams`.
    let qd = unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltQueryDirectoryParams) };
    if qd.mdl_address.is_null() {
        if qd.directory_buffer.is_null() {
            return None;
        }
        // Lock user buffer into an MDL safely before touching caller memory.
        // SAFETY: PASSIVE_LEVEL with valid `PFLT_CALLBACK_DATA`.
        let st = unsafe { FltLockUserBuffer(data) };
        if st < 0 {
            return None;
        }
    }
    // Re-read `mdl_address` after `FltLockUserBuffer`.
    // SAFETY: `cb.iopb` is valid.
    let qd_after =
        unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltQueryDirectoryParams) };
    if !qd_after.mdl_address.is_null() {
        return map_mdl_safe(qd_after.mdl_address);
    }
    if !qd_after.directory_buffer.is_null() {
        return Some(qd_after.directory_buffer.cast::<u8>());
    }
    None
}

fn map_mdl_safe(mdl: *mut Mdl) -> Option<*mut u8> {
    if mdl.is_null() {
        return None;
    }
    // SAFETY: `mdl` is a valid locked MDL from `FltMgr` / I/O Manager.
    let flags = unsafe { (*mdl).mdl_flags };
    let va = if (flags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) != 0 {
        // SAFETY: MDL is already mapped to system VA.
        unsafe { (*mdl).mapped_system_va }
    } else {
        // SAFETY: Maps MDL pages non-executably (`NORMAL_PAGE_PRIORITY_NO_EXECUTE`) into KernelMode.
        unsafe {
            MmMapLockedPagesSpecifyCache(
                mdl,
                0,
                MM_CACHED,
                null_mut(),
                0,
                NORMAL_PAGE_PRIORITY_NO_EXECUTE,
            )
        }
    };
    if va.is_null() {
        None
    } else {
        Some(va.cast::<u8>())
    }
}

fn resolve_dir_policy(
    view: PolicyBlobView<'_>,
    dir_path: &CanonicalNtPath,
) -> Option<(MountMode, Option<PolicyNode>)> {
    let root = view.node(0).ok()?;
    let mut best_mode = root.mount_mode().unwrap_or_else(|| view.default_mode());
    let mut curr_idx = 0u32;
    for seg in dir_path.all_segments() {
        let curr = view.node(curr_idx).ok()?;
        let Some(next_idx) = view.find_child(curr, seg).ok()? else {
            return Some((best_mode, None));
        };
        curr_idx = next_idx;
        let next_node = view.node(curr_idx).ok()?;
        if let Some(mode) = next_node.mount_mode() {
            best_mode = mode;
        }
    }
    let dir_node = view.node(curr_idx).ok()?;
    Some((best_mode, Some(dir_node)))
}

fn has_denied_child(view: PolicyBlobView<'_>, dir_node: Option<PolicyNode>) -> bool {
    let Some(node) = dir_node else {
        return false;
    };
    if node.edge_count == 0 {
        return false;
    }
    let Some(end) = node.first_edge.checked_add(node.edge_count) else {
        return true;
    };
    for edge_idx in node.first_edge..end {
        let Ok(edge) = view.edge(edge_idx) else {
            return true;
        };
        let Ok(target) = view.node(edge.target_node) else {
            return true;
        };
        if target.mount_mode() == Some(MountMode::Deny) {
            return true;
        }
    }
    false
}

fn is_child_denied(
    view: PolicyBlobView<'_>,
    dir_node: Option<PolicyNode>,
    child_upper: &[u16],
) -> bool {
    let Some(node) = dir_node else {
        return false;
    };
    if node.edge_count == 0 {
        return false;
    }
    let Ok(Some(child_idx)) = view.find_child(node, child_upper) else {
        return false;
    };
    view.node(child_idx).ok().and_then(|n| n.mount_mode()) == Some(MountMode::Deny)
}

fn fold_entry_names(entries: &[DirEntry]) -> Result<Vec<Vec<u16>>, NtStatus> {
    let mut folded = Vec::new();
    folded
        .try_reserve_exact(entries.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for entry in entries {
        let key = try_fold_utf16(&entry.file_name).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        folded.push(key);
    }
    Ok(folded)
}

fn alloc_skip_flags(len: usize) -> Result<Vec<bool>, NtStatus> {
    let mut flags = Vec::new();
    flags
        .try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    flags.resize(len, false);
    Ok(flags)
}

fn retain_unskipped(entries: &mut Vec<DirEntry>, skip: &[bool]) {
    let mut idx = 0usize;
    entries.retain(|_| {
        let keep = !skip[idx];
        idx += 1;
        keep
    });
}

fn build_merged_cursor(
    pid: u32,
    base_dir_path: &CanonicalNtPath,
    base_dir_upper: &[u16],
    delta_dir: Option<&[u16]>,
    wildcard_pattern: Option<&[u16]>,
) -> Result<DirEnumCursor, NtStatus> {
    let mut base_entries = try_scan_nt_directory(base_dir_upper)?;
    let mut delta_entries = match delta_dir {
        Some(dir) => try_scan_nt_directory(dir)?,
        None => Vec::new(),
    };
    let is_cow = delta_dir.is_some();

    // Pre-fold names and pre-allocate skip masks at PASSIVE_LEVEL so zero heap
    // allocations occur while holding `BOX_TABLE`'s `EX_SPIN_LOCK`.
    let base_folded = fold_entry_names(&base_entries)?;
    let delta_folded = fold_entry_names(&delta_entries)?;
    let mut base_skip = alloc_skip_flags(base_entries.len())?;
    let mut delta_skip = alloc_skip_flags(delta_entries.len())?;

    BOX_TABLE
        .with_box_for_pid(pid, |bx| {
            let view =
                PolicyBlobView::parse_trusted(&bx.policy_blob).ok_or(STATUS_ACCESS_DENIED)?;
            let (_, dir_node) =
                resolve_dir_policy(view, base_dir_path).ok_or(STATUS_ACCESS_DENIED)?;

            for (i, key) in base_folded.iter().enumerate() {
                if !is_dot_entry(key)
                    && ((is_cow && bx.overlay.is_base_child_hidden(base_dir_upper, key))
                        || is_child_denied(view, dir_node, key))
                {
                    base_skip[i] = true;
                }
            }
            for (i, key) in delta_folded.iter().enumerate() {
                if !is_dot_entry(key)
                    && ((is_cow && bx.overlay.is_unpromoted_delete_stub(base_dir_upper, key))
                        || is_child_denied(view, dir_node, key))
                {
                    delta_skip[i] = true;
                }
            }
            Ok::<(), NtStatus>(())
        })
        .ok_or(STATUS_ACCESS_DENIED)??;

    drop(base_folded);
    drop(delta_folded);
    retain_unskipped(&mut base_entries, &base_skip);
    retain_unskipped(&mut delta_entries, &delta_skip);
    drop(base_skip);
    drop(delta_skip);

    DirEnumCursor::try_build_with_filter(
        &base_entries,
        &delta_entries,
        wildcard_pattern,
        |_| false,
        |_| false,
        |_| false,
    )
    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
}

/// Lists every entry of `nt_dir_path`. A directory that does not exist lists
/// as empty; any other open, query, parse, or allocation failure is an error.
fn try_scan_nt_directory(nt_dir_path: &[u16]) -> Result<Vec<DirEntry>, NtStatus> {
    let mut out = Vec::new();
    scan_nt_directory_chunks(nt_dir_path, |parsed| {
        out.try_reserve(parsed.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        out.extend(parsed);
        Ok(false)
    })?;
    Ok(out)
}

/// Streams chunks of `nt_dir_path` into `on_chunk`, stopping early if `on_chunk`
/// returns `Ok(true)`. Missing directories complete cleanly without calling `on_chunk`.
fn scan_nt_directory_chunks(
    nt_dir_path: &[u16],
    mut on_chunk: impl FnMut(Vec<DirEntry>) -> Result<bool, NtStatus>,
) -> Result<(), NtStatus> {
    let Some(byte_len) = nt_dir_path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
    else {
        return Err(STATUS_UNEXPECTED_IO_ERROR);
    };
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: nt_dir_path.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    let mut handle: *mut c_void = null_mut();
    // SAFETY: PASSIVE_LEVEL kernel-mode directory open (`OBJ_KERNEL_HANDLE`, skipped by `PreCreate`).
    let st = unsafe {
        ZwCreateFile(
            &mut handle,
            FILE_GENERIC_READ | SYNCHRONIZE,
            &mut oa,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_DIRECTORY,
            FILE_SHARE_VALID_FLAGS,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null_mut(),
            0,
        )
    };
    if st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND {
        return Ok(());
    }
    if st < 0 || handle.is_null() {
        return Err(if st < 0 {
            st
        } else {
            STATUS_UNEXPECTED_IO_ERROR
        });
    }
    let dir_guard = KernelDirHandle(handle);

    let mut raw: Vec<u8> = Vec::new();
    if raw.try_reserve_exact(SCAN_CHUNK_BYTES).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    raw.resize(SCAN_CHUNK_BYTES, 0);

    let mut first = true;
    loop {
        let mut q_iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: Valid kernel directory handle and resident 32 KiB buffer at PASSIVE_LEVEL.
        let q_st = unsafe {
            ZwQueryDirectoryFile(
                dir_guard.0,
                null_mut(),
                null(),
                null_mut(),
                &mut q_iosb,
                raw.as_mut_ptr().cast(),
                SCAN_CHUNK_BYTES as u32,
                FILE_ID_BOTH_DIR_INFO_NT_CLASS,
                0,
                null(),
                u8::from(first),
            )
        };
        first = false;
        if q_st == STATUS_NO_MORE_FILES || q_st == STATUS_NO_SUCH_FILE {
            break;
        }
        if q_st < 0 {
            return Err(q_st);
        }
        let got = q_iosb.information.min(SCAN_CHUNK_BYTES);
        if got == 0 {
            break;
        }
        let parsed = parse_dir_buffer(DirInfoClass::FileIdBothDirectoryInformation, &raw[..got])
            .map_err(|e| match e {
                QueryDirError::OutOfMemory => STATUS_INSUFFICIENT_RESOURCES,
                _ => STATUS_UNEXPECTED_IO_ERROR,
            })?;
        if on_chunk(parsed)? {
            break;
        }
    }
    Ok(())
}

fn is_dot_entry(name: &[u16]) -> bool {
    name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16]
}

/// Returns whether the merged `OverlayCoW` view of `base_dir_upper` has any
/// entry other than `.` and `..`, failing if either layer cannot be read.
pub(crate) fn overlay_dir_has_entries(
    box_id: [u8; 16],
    box_root_upper: &[u16],
    base_dir_upper: &[u16],
) -> Result<bool, NtStatus> {
    let base_dir_path =
        CanonicalNtPath::parse_utf16(base_dir_upper).map_err(|_| STATUS_UNEXPECTED_IO_ERROR)?;
    let delta_dir =
        map_base_to_delta(box_root_upper, &base_dir_path).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let mut found_delta = false;
    scan_nt_directory_chunks(&delta_dir, |chunk| {
        for entry in chunk {
            if is_dot_entry(&entry.file_name) {
                continue;
            }
            let child_upper =
                try_fold_utf16(&entry.file_name).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            let is_stub = BOX_TABLE
                .with_box(box_id, |bx| {
                    bx.overlay
                        .is_unpromoted_delete_stub(base_dir_upper, &child_upper)
                })
                .unwrap_or(false);
            if !is_stub {
                found_delta = true;
                return Ok(true);
            }
        }
        Ok(false)
    })?;
    if found_delta {
        return Ok(true);
    }
    base_dir_has_visible_entries(box_id, base_dir_upper)
}

/// Returns whether the Base directory `base_dir_upper` still has a child the
/// box can see, failing if it cannot be read.
pub(crate) fn base_dir_has_visible_entries(
    box_id: [u8; 16],
    base_dir_upper: &[u16],
) -> Result<bool, NtStatus> {
    let mut found = false;
    scan_nt_directory_chunks(base_dir_upper, |chunk| {
        for entry in chunk {
            if is_dot_entry(&entry.file_name) {
                continue;
            }
            let child_upper =
                try_fold_utf16(&entry.file_name).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            if !BOX_TABLE.is_cow_base_child_hidden_in_box(box_id, base_dir_upper, &child_upper) {
                found = true;
                return Ok(true);
            }
        }
        Ok(false)
    })?;
    Ok(found)
}

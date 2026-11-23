//! Ring 0 `IRP_MJ_DIRECTORY_CONTROL` (`IRP_MN_QUERY_DIRECTORY`) merged view
//! synthesis for `OverlayCoW` directories.
//!
//! Attaches a per-handle `FLT_STREAMHANDLE_CONTEXT` holding a stateful
//! [`DirEnumCursor`] so Base and Delta directory contents are merged once per
//! scan (hiding `Deny` children, tombstones, and opaque Base subtrees while
//! deduplicating Delta over Base with NT `$UpCase` equivalence) and paginated
//! cleanly across repeated `FindNextFileW` calls.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null, null_mut, slice_from_raw_parts, slice_from_raw_parts_mut};

use holt_abi::MountMode;
use holt_vfs_core::{
    CanonicalNtPath, DeltaPathMatch, DirEntry, DirEnumCursor, DirInfoClass, QueryDirError,
    canonical_nt_utf16, classify_delta_path, map_base_to_delta, parse_dir_buffer,
};

use super::ffi::{
    ExAcquireSpinLockExclusive, ExReleaseSpinLockExclusive, FILE_ATTRIBUTE_DIRECTORY,
    FILE_DIRECTORY_FILE, FILE_GENERIC_READ, FILE_OPEN, FILE_SHARE_VALID_FLAGS,
    FILE_SYNCHRONOUS_IO_NONALERT, FLT_PREOP_COMPLETE, FLT_PREOP_SUCCESS_NO_CALLBACK,
    FLT_SET_CONTEXT_REPLACE_IF_EXISTS, FLT_STREAMHANDLE_CONTEXT, FltAllocateContext,
    FltCallbackData, FltGetStreamHandleContext, FltLockUserBuffer, FltQueryDirectoryParams,
    FltRelatedObjects, FltReleaseContext, FltSetStreamHandleContext, IRP_MN_QUERY_DIRECTORY,
    IoStatusBlock, MDL_MAPPED_TO_SYSTEM_VA, MDL_SOURCE_IS_NONPAGED_POOL, MM_CACHED, Mdl,
    MmMapLockedPagesSpecifyCache, NON_PAGED_POOL_NX, NORMAL_PAGE_PRIORITY_NO_EXECUTE,
    OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, ObjectAttributes, PsGetCurrentProcessId,
    SL_RESTART_SCAN, SL_RETURN_SINGLE_ENTRY, STATUS_BUFFER_OVERFLOW, STATUS_NO_MORE_FILES,
    STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, SYNCHRONIZE, UnicodeString,
    ZwClose, ZwCreateFile, ZwQueryDirectoryFile,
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
    let Some((_box_id, box_root_upper)) = BOX_TABLE.box_context_for_pid(pid) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    let Some(canonical) = query_canonical_path(data) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    // Unwrap Delta handle back to its logical Base directory path.
    let (base_dir_path, base_dir_upper) = match classify_delta_path(&canonical, &box_root_upper) {
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: Some(base_u),
        } => {
            let Ok(parsed) = CanonicalNtPath::parse_utf16(&base_u) else {
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            };
            (parsed, base_u)
        }
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: None,
        } => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        DeltaPathMatch::OtherBoxDelta => {
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        DeltaPathMatch::NotInDelta => {
            let Some(u) = canonical_nt_utf16(&canonical) else {
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            };
            (canonical, u)
        }
    };

    let Some(res) = BOX_TABLE.lookup_path_for_pid(pid, &base_dir_path) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    match res.mode {
        MountMode::Deny => {
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        MountMode::OverlayCoW => {}
        MountMode::ReadOnly | MountMode::DirectRw => return FLT_PREOP_SUCCESS_NO_CALLBACK,
    }

    // SAFETY: `cb.iopb` holds `FLT_PARAMETERS.DirectoryControl.QueryDirectory` at `create_params` offset.
    let qd = unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltQueryDirectoryParams) };
    let Some(info_class) = DirInfoClass::from_nt_class(qd.file_information_class) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    if qd.length == 0 {
        cb.io_status.status = STATUS_BUFFER_OVERFLOW;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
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
            if v.try_reserve_exact(len).is_ok() {
                v.extend_from_slice(slice);
                Some(v)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Acquire or initialize the per-handle `DirStreamHandleContext`.
    let Some(ctx_guard) = get_or_create_context(flt_objects) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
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
        let delta_dir = map_base_to_delta(&box_root_upper, &base_dir_path);
        let built = build_merged_cursor(
            pid,
            &base_dir_path,
            &base_dir_upper,
            delta_dir.as_deref(),
            pattern.as_deref(),
        );
        let boxed = Box::into_raw(Box::new(built));
        // SAFETY: Exclusive spinlock swap of cursor pointer; old cursor freed outside lock.
        let old_ptr = {
            let irql = unsafe { ExAcquireSpinLockExclusive(ctx.lock.get()) };
            let prev = unsafe { core::ptr::replace(ctx.cursor.get(), boxed) };
            unsafe { *ctx.emitted_any.get() = false };
            unsafe { ExReleaseSpinLockExclusive(ctx.lock.get(), irql) };
            prev
        };
        if !old_ptr.is_null() {
            // SAFETY: `old_ptr` was allocated via `Box::into_raw`.
            unsafe { drop(Box::from_raw(old_ptr)) };
        }
    }

    // Lock and map the caller's output buffer safely.
    let Some(out_ptr) = map_output_buffer(data, cb) else {
        cb.io_status.status = STATUS_BUFFER_OVERFLOW;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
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
                Err(_) => (STATUS_NO_MORE_FILES, 0),
            }
        };
        // SAFETY: Releases spinlock at saved IRQL.
        unsafe { ExReleaseSpinLockExclusive(ctx.lock.get(), irql) };
        res
    };

    cb.io_status.status = status;
    cb.io_status.information = bytes_written;
    FLT_PREOP_COMPLETE
}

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
    let set_st = unsafe {
        FltSetStreamHandleContext(
            instance,
            file_object,
            FLT_SET_CONTEXT_REPLACE_IF_EXISTS,
            created,
            &mut old,
        )
    };
    if !old.is_null() {
        // SAFETY: Releases displaced context returned by `FltSetStreamHandleContext`.
        unsafe { FltReleaseContext(old) };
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

fn build_merged_cursor(
    pid: u32,
    base_dir_path: &CanonicalNtPath,
    base_dir_upper: &[u16],
    delta_dir: Option<&[u16]>,
    wildcard_pattern: Option<&[u16]>,
) -> DirEnumCursor {
    let base_entries = scan_nt_directory(base_dir_upper);
    let delta_entries = delta_dir.map(scan_nt_directory).unwrap_or_default();

    DirEnumCursor::build_with_filter(
        &base_entries,
        &delta_entries,
        wildcard_pattern,
        |child_upper| BOX_TABLE.is_cow_base_child_hidden(pid, base_dir_upper, child_upper),
        |child_name| {
            let Ok(child_path) = base_dir_path.join_segment(child_name) else {
                return false;
            };
            BOX_TABLE
                .lookup_path_for_pid(pid, &child_path)
                .map(|r| r.mode == MountMode::Deny)
                .unwrap_or(false)
        },
    )
}

fn scan_nt_directory(nt_dir_path: &[u16]) -> Vec<DirEntry> {
    let Some(byte_len) = nt_dir_path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
    else {
        return Vec::new();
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
    if st < 0 || handle.is_null() {
        return Vec::new();
    }
    let dir_guard = KernelDirHandle(handle);

    let mut raw: Vec<u8> = Vec::new();
    if raw.try_reserve_exact(SCAN_CHUNK_BYTES).is_err() {
        return Vec::new();
    }
    raw.resize(SCAN_CHUNK_BYTES, 0);

    let mut out = Vec::new();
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
        if q_st == STATUS_NO_MORE_FILES || q_st == STATUS_NO_SUCH_FILE || q_st < 0 {
            break;
        }
        let got = q_iosb.information.min(SCAN_CHUNK_BYTES);
        if got == 0 {
            break;
        }
        if let Ok(parsed) =
            parse_dir_buffer(DirInfoClass::FileIdBothDirectoryInformation, &raw[..got])
        {
            if out.try_reserve(parsed.len()).is_err() {
                break;
            }
            out.extend(parsed);
        }
    }
    out
}

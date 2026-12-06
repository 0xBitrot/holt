//! Ring 0 sparse 64 KiB block-bitmap CoW engine for large (`> 16 MiB`) NTFS files.
//!
//! Avoids synchronous multi-gigabyte copies on `PreCreate`: promotes Base into a
//! sparse NTFS Delta file (`FSCTL_SET_SPARSE`) with zero physical allocation,
//! stages clean edge blocks on `PreWrite`, merges `Delta`/`Base`/`Zero` on
//! `PreRead`, and eagerly materializes remaining clean blocks if mapped into a
//! section (`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`) so paging I/O never
//! triggers recursive kernel opens.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::{null, null_mut, slice_from_raw_parts_mut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use holt_vfs_core::{BlockSource, SPARSE_BLOCK_BYTES, SparseBitmap};

use super::cow::{open_existing_read, open_existing_write};
use super::ffi::{
    FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN, FILE_SHARE_VALID_FLAGS, FILE_STANDARD_INFORMATION_CLASS,
    FILE_SYNCHRONOUS_IO_NONALERT, FLT_POSTOP_FINISH_PROCESSING, FLT_PREOP_COMPLETE,
    FLT_PREOP_DISALLOW_FASTIO, FLT_PREOP_SUCCESS_NO_CALLBACK, FLT_PREOP_SYNCHRONIZE,
    FLTFL_CALLBACK_DATA_FAST_IO_OPERATION, FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
    FLTFL_POST_OPERATION_DRAINING, FO_NO_INTERMEDIATE_BUFFERING, FO_SYNCHRONOUS_IO,
    FS_FILTER_SYNC_TYPE_CREATE_SECTION, FileObjectHeader, FileStandardInformation,
    FltAcquireForSectionSyncParams, FltCallbackData, FltClose, FltCreateFileEx, FltLockUserBuffer,
    FltQueryInformationFile, FltReadFile, FltReadWriteParams, FltRelatedObjects, FltWriteFile,
    IO_IGNORE_SHARE_ACCESS_CHECK, IRP_PAGING_IO, IoStatusBlock, NtStatus, ObfDereferenceObject,
    PsGetCurrentThreadId, STATUS_END_OF_FILE, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNEXPECTED_IO_ERROR, SYNCHRONIZE, ZwReadFile,
    ZwWriteFile, map_mdl_safe, with_nt_object_attributes,
};
use super::flt::{any_sparse_streams, existing_stream_context};
use super::state::{KernelPushLock, PoolArc, reclaim_raw, try_box_raw};

mod io;

use io::{
    advance_sync_byte_offset, complete_err, is_no_intermediate_buffering, lock_and_map_read_buffer,
    materialize_all, open_delta_buffered, read_handle_exact, stage_block_to_delta,
    write_handle_exact,
};

const CHUNK_BYTES: usize = SPARSE_BLOCK_BYTES as usize;
const FILE_WRITE_TO_END_OF_FILE_I64: i64 = -1;

struct FltCachedFile {
    handle: *mut c_void,
    file_object: *mut c_void,
}

impl Drop for FltCachedFile {
    fn drop(&mut self) {
        if !self.file_object.is_null() {
            // SAFETY: Releases the `FILE_OBJECT` reference returned by `FltCreateFileEx`.
            unsafe { ObfDereferenceObject(self.file_object) };
        }
        if !self.handle.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` from `FltCreateFileEx` at `PASSIVE_LEVEL`.
            unsafe { FltClose(self.handle) };
        }
    }
}

struct PendingSparseWrite {
    state: PoolArc<SparseFileState>,
    write_off: u64,
    write_len: u32,
    /// `FILE_WRITE_TO_END_OF_FILE`: `write_off` is only the EOF seen in
    /// pre-write; concurrent appends may have captured the same value.
    append: bool,
}

/// Deferred sparse bitmap resize committed only after NTFS confirms the
/// `FileEndOfFileInformation` / `FileAllocationInformation` IRP succeeded.
pub(super) struct PendingSparseResize {
    state: PoolArc<SparseFileState>,
    new_size: u64,
    shrink_only: bool,
}

struct BypassThreadGuard<'a>(&'a AtomicUsize);

impl Drop for BypassThreadGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

#[inline]
fn current_thread_id() -> usize {
    // SAFETY: `PsGetCurrentThreadId` is safe at IRQL <= DISPATCH_LEVEL.
    unsafe { PsGetCurrentThreadId() as usize }
}

/// Shared per-file sparse bitmap state stored on `BoxEntry` and pinned onto
/// `DeltaStreamContext` (`FLT_STREAM_CONTEXT`).
pub struct SparseFileState {
    lock: KernelPushLock,
    bitmap: UnsafeCell<SparseBitmap>,
    pub base_upper: Vec<u16>,
    delta_upper: UnsafeCell<Vec<u16>>,
    pub fully_materialized: AtomicBool,
    bypass_tid: AtomicUsize,
}

// SAFETY: `bitmap` and `delta_upper` are exclusively serialized by `lock`; `base_upper` is immutable.
unsafe impl Send for SparseFileState {}
// SAFETY: Thread-safe access enforced by `lock`, `fully_materialized`, and `bypass_tid`.
unsafe impl Sync for SparseFileState {}

impl SparseFileState {
    pub fn try_new(
        bitmap: SparseBitmap,
        base_upper: Vec<u16>,
        delta_upper: Vec<u16>,
    ) -> Option<PoolArc<Self>> {
        let materialized = bitmap.is_fully_materialized();
        PoolArc::try_new_init(
            Self {
                lock: KernelPushLock::uninit(),
                bitmap: UnsafeCell::new(bitmap),
                base_upper,
                delta_upper: UnsafeCell::new(delta_upper),
                fully_materialized: AtomicBool::new(materialized),
                bypass_tid: AtomicUsize::new(0),
            },
            |s| {
                // SAFETY: `s` is pinned inside `PoolArcInner` at PASSIVE_LEVEL.
                unsafe { s.lock.init_in_place() };
            },
        )
    }

    #[inline]
    fn is_bypassed_on_current_thread(&self) -> bool {
        let tid = self.bypass_tid.load(Ordering::Acquire);
        tid != 0 && tid == current_thread_id()
    }

    pub fn update_delta_upper(&self, delta_upper: Vec<u16>) {
        let _guard = self.lock.lock_exclusive();
        // SAFETY: Serialized by `self.lock` at PASSIVE_LEVEL.
        unsafe { *self.delta_upper.get() = delta_upper };
    }

    pub fn truncate_to_zero(&self) {
        let _guard = self.lock.lock_exclusive();
        // SAFETY: Serialized by `self.lock`.
        let bitmap = unsafe { &mut *self.bitmap.get() };
        let _ = bitmap.truncate(0);
        self.fully_materialized.store(true, Ordering::Release);
    }

    /// Flushes every remaining clean Base block into the sparse Delta file at
    /// `PASSIVE_LEVEL` so persisted Delta files remain complete after teardown.
    pub fn materialize_to_disk(&self) -> Result<(), NtStatus> {
        if self.fully_materialized.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.lock.lock_exclusive();
        if self.fully_materialized.load(Ordering::Acquire) {
            return Ok(());
        }
        // SAFETY: Serialized by `self.lock`.
        let bitmap = unsafe { &mut *self.bitmap.get() };
        let mut ranges = Vec::new();
        if !bitmap.clean_block_ranges(&mut ranges) {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        if !ranges.is_empty() {
            let Some(base_handle) = open_existing_read(&self.base_upper) else {
                return Err(STATUS_UNEXPECTED_IO_ERROR);
            };
            // SAFETY: Serialized by `self.lock`.
            let delta_upper = unsafe { &*self.delta_upper.get() };
            let delta_handle = open_existing_write(delta_upper)?;

            let mut buf = Vec::new();
            buf.try_reserve_exact(CHUNK_BYTES)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            buf.resize(CHUNK_BYTES, 0);

            self.bypass_tid
                .store(current_thread_id(), Ordering::Release);
            let _bypass = BypassThreadGuard(&self.bypass_tid);

            for (mut off, mut rem) in ranges {
                while rem > 0 {
                    let want = rem.min(SPARSE_BLOCK_BYTES) as usize;
                    read_handle_exact(base_handle.0, off as i64, &mut buf[..want])?;
                    write_handle_exact(delta_handle.0, off as i64, &buf[..want])?;
                    let _ = bitmap.mark_range_dirty(off, want as u64);
                    off += want as u64;
                    rem -= want as u64;
                }
            }
        }
        self.fully_materialized.store(true, Ordering::Release);
        Ok(())
    }
}

/// `IRP_MJ_READ` pre-operation callback serving `Base`/`Delta`/`Zero` segments
/// for active sparse CoW files.
///
/// # Safety
/// Invoked by `FltMgr` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_read(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if !any_sparse_streams() || data.is_null() || flt_objects.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for `PreRead`.
    let cb = unsafe { &mut *data };
    if cb.iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `cb.iopb` is non-null.
    let irp_flags = unsafe { (*cb.iopb).irp_flags };
    if (irp_flags & IRP_PAGING_IO) != 0 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (cb.flags & FLTFL_CALLBACK_DATA_FAST_IO_OPERATION) != 0 {
        let needs_irp = existing_stream_context(flt_objects)
            .and_then(|ctx| ctx.context().get_sparse_state())
            .is_some_and(|st| !st.fully_materialized.load(Ordering::Acquire));
        return if needs_irp {
            FLT_PREOP_DISALLOW_FASTIO
        } else {
            FLT_PREOP_SUCCESS_NO_CALLBACK
        };
    }

    let Some(stream_ctx) = existing_stream_context(flt_objects) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    let Some(state) = stream_ctx.context().get_sparse_state() else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    if state.fully_materialized.load(Ordering::Acquire) || state.is_bypassed_on_current_thread() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: `cb.iopb` holds `FltReadWriteParams` for `IRP_MJ_READ`.
    let rw = unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltReadWriteParams) };
    if rw.length == 0 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if rw.byte_offset < 0 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let read_off = rw.byte_offset as u64;
    let read_len = rw.length;

    let _guard = state.lock.lock_exclusive();
    if state.fully_materialized.load(Ordering::Acquire) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: Serialized by `state.lock`.
    let bitmap = unsafe { &*state.bitmap.get() };
    let eof = bitmap.eof();
    if read_off >= eof {
        cb.io_status.status = STATUS_END_OF_FILE;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }

    let mut segments = Vec::new();
    if !bitmap.plan_read_segments(read_off, read_len, &mut segments) {
        return complete_err(cb, STATUS_INSUFFICIENT_RESOURCES);
    }
    if segments.iter().all(|s| s.source == BlockSource::Delta) {
        // Every requested block already lives in Delta; let NTFS satisfy it natively.
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: `flt_objects` is valid for this callback at `PASSIVE_LEVEL`.
    let (filter, instance, file_object) = unsafe {
        (
            (*flt_objects).filter,
            (*flt_objects).instance,
            (*flt_objects).file_object,
        )
    };
    let Some(dst_ptr) = lock_and_map_read_buffer(data, cb, rw) else {
        return complete_err(cb, STATUS_INSUFFICIENT_RESOURCES);
    };
    // SAFETY: `dst_ptr` points to a mapped caller MDL buffer of `read_len` bytes.
    let dst = unsafe { &mut *slice_from_raw_parts_mut(dst_ptr, read_len as usize) };

    let unbuffered = is_no_intermediate_buffering(file_object);
    let mut delta_buffered: Option<FltCachedFile> = None;
    let mut base_handle = None;
    let mut total_read = 0usize;
    let mut cursor = 0usize;

    for seg in segments {
        let seg_len = (seg.len as usize).min(dst.len().saturating_sub(cursor));
        if seg_len == 0 {
            continue;
        }
        let out_slice = &mut dst[cursor..cursor + seg_len];
        match seg.source {
            BlockSource::Zero => {
                out_slice.fill(0);
                // Zero tail beyond EOF does not count toward `Information`.
            }
            BlockSource::Delta => {
                let (target_fo, read_flags) = if unbuffered {
                    if delta_buffered.is_none() {
                        // SAFETY: Serialized by `state.lock`.
                        let delta_path = unsafe { &*state.delta_upper.get() };
                        match open_delta_buffered(filter, instance, delta_path) {
                            Ok(f) => delta_buffered = Some(f),
                            Err(st) => return complete_err(cb, st),
                        }
                    }
                    (
                        delta_buffered.as_ref().expect("opened above").file_object,
                        FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                    )
                } else {
                    (file_object, 0)
                };
                let mut got = 0u32;
                let off_i64 = seg.file_offset as i64;
                // SAFETY: `instance` & `target_fo` target Delta below our altitude (no re-entry).
                let st = unsafe {
                    FltReadFile(
                        instance,
                        target_fo,
                        &off_i64,
                        seg_len as u32,
                        out_slice.as_mut_ptr().cast(),
                        read_flags,
                        &mut got,
                        null(),
                        null_mut(),
                    )
                };
                if st < 0 && st != STATUS_END_OF_FILE {
                    return complete_err(cb, st);
                }
                let filled = (got as usize).min(seg_len);
                out_slice[filled..].fill(0);
                total_read += seg_len;
            }
            BlockSource::Base => {
                if base_handle.is_none() {
                    let Some(h) = open_existing_read(&state.base_upper) else {
                        return complete_err(cb, STATUS_UNEXPECTED_IO_ERROR);
                    };
                    base_handle = Some(h);
                }
                let h = base_handle.as_ref().expect("opened above");
                if let Err(st) = read_handle_exact(h.0, seg.file_offset as i64, out_slice) {
                    return complete_err(cb, st);
                }
                total_read += seg_len;
            }
        }
        cursor += seg_len;
    }

    // Clamp `Information` to logical EOF and advance `CurrentByteOffset` for synchronous opens.
    let capped = total_read.min(eof.saturating_sub(read_off) as usize);
    advance_sync_byte_offset(file_object, read_off, capped);
    cb.io_status.status = STATUS_SUCCESS;
    cb.io_status.information = capped;
    FLT_PREOP_COMPLETE
}

/// `IRP_MJ_WRITE` pre-operation callback staging clean edge 64 KiB blocks from Base
/// into Delta before NTFS executes the write; dirty bitmap updates defer to `on_post_write`.
///
/// # Safety
/// Invoked by `FltMgr` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_write(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut *mut c_void,
) -> i32 {
    if !any_sparse_streams() || data.is_null() || flt_objects.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for `PreWrite`.
    let cb = unsafe { &mut *data };
    if cb.iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `cb.iopb` is non-null.
    let irp_flags = unsafe { (*cb.iopb).irp_flags };
    if (irp_flags & IRP_PAGING_IO) != 0 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (cb.flags & FLTFL_CALLBACK_DATA_FAST_IO_OPERATION) != 0 {
        let needs_irp = existing_stream_context(flt_objects)
            .and_then(|ctx| ctx.context().get_sparse_state())
            .is_some_and(|st| !st.fully_materialized.load(Ordering::Acquire));
        return if needs_irp {
            FLT_PREOP_DISALLOW_FASTIO
        } else {
            FLT_PREOP_SUCCESS_NO_CALLBACK
        };
    }

    let Some(stream_ctx) = existing_stream_context(flt_objects) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    let Some(state) = stream_ctx.context().get_sparse_state() else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    if state.fully_materialized.load(Ordering::Acquire) || state.is_bypassed_on_current_thread() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: `cb.iopb` holds `FltReadWriteParams` for `IRP_MJ_WRITE`.
    let rw = unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltReadWriteParams) };
    if rw.length == 0 || rw.byte_offset < FILE_WRITE_TO_END_OF_FILE_I64 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: `flt_objects` is valid for this callback at `PASSIVE_LEVEL`.
    let (filter, instance, file_object) = unsafe {
        (
            (*flt_objects).filter,
            (*flt_objects).instance,
            (*flt_objects).file_object,
        )
    };

    let write_off = {
        let _guard = state.lock.lock_exclusive();
        if state.fully_materialized.load(Ordering::Acquire) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        // SAFETY: Serialized by `state.lock`.
        let bitmap = unsafe { &mut *state.bitmap.get() };
        let write_off = if rw.byte_offset == FILE_WRITE_TO_END_OF_FILE_I64 {
            bitmap.eof()
        } else {
            rw.byte_offset as u64
        };
        let write_len = rw.length;
        if write_off.checked_add(write_len as u64).is_none() {
            return complete_err(cb, STATUS_INVALID_PARAMETER);
        }

        let (head_blk, tail_blk) = bitmap.unaligned_edge_blocks(write_off, write_len);
        if head_blk.is_some() || tail_blk.is_some() {
            let Some(base_handle) = open_existing_read(&state.base_upper) else {
                return complete_err(cb, STATUS_UNEXPECTED_IO_ERROR);
            };
            let mut stage_buf = Vec::new();
            if stage_buf.try_reserve_exact(CHUNK_BYTES).is_err() {
                return complete_err(cb, STATUS_INSUFFICIENT_RESOURCES);
            }
            stage_buf.resize(CHUNK_BYTES, 0);
            let base_size = bitmap.base_size();
            // SAFETY: Serialized by `state.lock`.
            let delta_upper = unsafe { &*state.delta_upper.get() };
            let mut delta_buffered = None;
            for blk in [head_blk, tail_blk].into_iter().flatten() {
                if let Err(st) = stage_block_to_delta(
                    base_handle.0,
                    filter,
                    instance,
                    file_object,
                    delta_upper,
                    &mut delta_buffered,
                    blk,
                    base_size,
                    &mut stage_buf,
                ) {
                    return complete_err(cb, st);
                }
                let blk_off = blk * SPARSE_BLOCK_BYTES;
                let blk_len = base_size.saturating_sub(blk_off).min(SPARSE_BLOCK_BYTES);
                let _ = bitmap.mark_range_dirty(blk_off, blk_len);
            }
        }
        write_off
    };

    let pending = PendingSparseWrite {
        state,
        write_off,
        write_len: rw.length,
        append: rw.byte_offset == FILE_WRITE_TO_END_OF_FILE_I64,
    };
    let Ok(ctx_ptr) = try_box_raw(pending) else {
        return complete_err(cb, STATUS_INSUFFICIENT_RESOURCES);
    };
    // SAFETY: `completion_context` is the FltMgr out-parameter of `PreWrite`.
    unsafe { *completion_context = ctx_ptr };
    FLT_PREOP_SYNCHRONIZE
}

/// `IRP_MJ_WRITE` post-operation callback marking the sparse bitmap dirty only
/// when NTFS completed the write cleanly.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` (`FLT_PREOP_SYNCHRONIZE`) with a
/// `completion_context` allocated by `on_pre_write`.
pub unsafe extern "system" fn on_post_write(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut c_void,
    flags: u32,
) -> i32 {
    if completion_context.is_null() {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    // SAFETY: Reclaimed once from `on_pre_write`'s `try_box_raw`.
    let work = unsafe { reclaim_raw::<PendingSparseWrite>(completion_context) };
    if data.is_null() || (flags & FLTFL_POST_OPERATION_DRAINING) != 0 {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    // SAFETY: `data` is valid in post-write.
    let cb = unsafe { &*data };
    if cb.io_status.status < 0 {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    let actual_len = (cb.io_status.information as u64).min(work.write_len as u64);
    if actual_len == 0 {
        return FLT_POSTOP_FINISH_PROCESSING;
    }
    // Appends land at NTFS's EOF at execution time, which can be past the
    // EOF captured in pre-write when appends race. They always start at or
    // beyond `base_size`, so only `eof` needs to move: take it from NTFS.
    let append_eof = if work.append {
        query_stream_eof(flt_objects)
    } else {
        None
    };
    let _guard = work.state.lock.lock_exclusive();
    // SAFETY: Serialized by `work.state.lock`.
    let bitmap = unsafe { &mut *work.state.bitmap.get() };
    match append_eof {
        Some(eof) => bitmap.extend_eof(eof),
        None => {
            let _ = bitmap.mark_range_dirty(work.write_off, actual_len);
        }
    }
    if bitmap.is_fully_materialized() {
        work.state.fully_materialized.store(true, Ordering::Release);
    }
    FLT_POSTOP_FINISH_PROCESSING
}

/// Handles `FileEndOfFileInformation` (`shrink_only = false`) or
/// `FileAllocationInformation` (`shrink_only = true`) on a sparse CoW stream
/// before NTFS updates size: stages any clean partial tail block in full and
/// returns a [`PendingSparseResize`] whose bitmap update commits only after
/// NTFS confirms the resize succeeded.
pub(super) fn handle_pre_set_size(
    flt_objects: *const FltRelatedObjects,
    new_size: i64,
    shrink_only: bool,
) -> Result<Option<PendingSparseResize>, NtStatus> {
    if !any_sparse_streams() || new_size < 0 {
        return Ok(None);
    }
    let Some(stream_ctx) = existing_stream_context(flt_objects) else {
        return Ok(None);
    };
    let Some(state) = stream_ctx.context().get_sparse_state() else {
        return Ok(None);
    };
    if state.fully_materialized.load(Ordering::Acquire) {
        return Ok(None);
    }
    // SAFETY: `flt_objects` is valid at `PASSIVE_LEVEL`.
    let (filter, instance, file_object) = unsafe {
        (
            (*flt_objects).filter,
            (*flt_objects).instance,
            (*flt_objects).file_object,
        )
    };

    let new_size_u64 = new_size as u64;
    {
        let _guard = state.lock.lock_exclusive();
        if state.fully_materialized.load(Ordering::Acquire) {
            return Ok(None);
        }
        // SAFETY: Serialized by `state.lock`.
        let bitmap = unsafe { &mut *state.bitmap.get() };
        if (shrink_only && new_size_u64 >= bitmap.eof())
            || (!shrink_only && new_size_u64 == bitmap.eof())
        {
            return Ok(None);
        }
        if let Some(tail_blk) = bitmap.truncate_tail_block(new_size_u64) {
            let Some(base_handle) = open_existing_read(&state.base_upper) else {
                return Err(STATUS_UNEXPECTED_IO_ERROR);
            };
            let mut stage_buf = Vec::new();
            stage_buf
                .try_reserve_exact(CHUNK_BYTES)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            stage_buf.resize(CHUNK_BYTES, 0);
            let base_size = bitmap.base_size();
            // SAFETY: Serialized by `state.lock`.
            let delta_upper = unsafe { &*state.delta_upper.get() };
            let mut delta_buffered = None;
            // Stage the full Base block so Delta holds valid data even if NTFS
            // subsequently rejects the resize.
            stage_block_to_delta(
                base_handle.0,
                filter,
                instance,
                file_object,
                delta_upper,
                &mut delta_buffered,
                tail_blk,
                base_size,
                &mut stage_buf,
            )?;
            let blk_off = tail_blk * SPARSE_BLOCK_BYTES;
            let blk_len = base_size.saturating_sub(blk_off).min(SPARSE_BLOCK_BYTES);
            let _ = bitmap.mark_range_dirty(blk_off, blk_len);
            if bitmap.is_fully_materialized() {
                state.fully_materialized.store(true, Ordering::Release);
                return Ok(None);
            }
        }
    }
    Ok(Some(PendingSparseResize {
        state,
        new_size: new_size_u64,
        shrink_only,
    }))
}

/// Commits a deferred sparse resize in `on_post_set_information` at
/// `PASSIVE_LEVEL` once NTFS confirmed the operation succeeded.
pub(super) fn finish_post_set_size(
    flt_objects: *const FltRelatedObjects,
    pending: PendingSparseResize,
) {
    // `FileAllocationInformation` rounds allocation size up to NTFS cluster
    // boundaries; query the resulting EOF so `bitmap.eof` matches NTFS exactly.
    let committed_size = if pending.shrink_only {
        query_stream_eof(flt_objects).unwrap_or(pending.new_size)
    } else {
        pending.new_size
    };

    let _guard = pending.state.lock.lock_exclusive();
    if pending.state.fully_materialized.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: Serialized by `pending.state.lock`.
    let bitmap = unsafe { &mut *pending.state.bitmap.get() };
    if pending.shrink_only && committed_size >= bitmap.eof() {
        return;
    }
    let _ = bitmap.truncate(committed_size);
    if bitmap.is_fully_materialized() {
        pending
            .state
            .fully_materialized
            .store(true, Ordering::Release);
    }
}

fn query_stream_eof(flt_objects: *const FltRelatedObjects) -> Option<u64> {
    if flt_objects.is_null() {
        return None;
    }
    let mut info: FileStandardInformation = unsafe { core::mem::zeroed() };
    // SAFETY: `PASSIVE_LEVEL` query on the post-op's `FILE_OBJECT`; `info` is resident.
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
    (st >= 0 && info.end_of_file >= 0).then_some(info.end_of_file as u64)
}

/// `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` pre-operation callback eagerly
/// materializing all clean Base blocks at `PASSIVE_LEVEL` before `CreateFileMapping`
/// triggers paging I/O.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_acquire_section_sync(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if !any_sparse_streams() || data.is_null() || flt_objects.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for this FS filter callback.
    let cb = unsafe { &mut *data };
    if cb.iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `cb.iopb` holds `FltAcquireForSectionSyncParams`.
    let params = unsafe {
        &*(&(*cb.iopb).create_params as *const _ as *const FltAcquireForSectionSyncParams)
    };
    if params.sync_type != FS_FILTER_SYNC_TYPE_CREATE_SECTION {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    let Some(stream_ctx) = existing_stream_context(flt_objects) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    let Some(state) = stream_ctx.context().get_sparse_state() else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };
    if state.fully_materialized.load(Ordering::Acquire) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: `flt_objects` is valid at `PASSIVE_LEVEL`.
    let (filter, instance, file_object) = unsafe {
        (
            (*flt_objects).filter,
            (*flt_objects).instance,
            (*flt_objects).file_object,
        )
    };
    if let Err(st) = materialize_all(&state, filter, instance, file_object) {
        return complete_err(cb, st);
    }
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

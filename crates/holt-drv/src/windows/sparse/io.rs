//! Sparse CoW block I/O: Base-to-Delta staging and materialization, exact
//! handle reads/writes, buffered Delta opens, and caller-buffer mapping.

use super::*;

pub(super) fn materialize_all(
    state: &SparseFileState,
    filter: *mut c_void,
    instance: *mut c_void,
    file_object: *mut c_void,
) -> Result<(), NtStatus> {
    let _guard = state.lock.lock_exclusive();
    if state.fully_materialized.load(Ordering::Acquire) {
        return Ok(());
    }
    // SAFETY: Serialized by `state.lock`.
    let bitmap = unsafe { &mut *state.bitmap.get() };
    let mut ranges = Vec::new();
    if !bitmap.clean_block_ranges(&mut ranges) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    if !ranges.is_empty() {
        let Some(base_handle) = open_existing_read(&state.base_upper) else {
            return Err(STATUS_UNEXPECTED_IO_ERROR);
        };
        let mut buf = Vec::new();
        buf.try_reserve_exact(CHUNK_BYTES)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        buf.resize(CHUNK_BYTES, 0);

        // SAFETY: Serialized by `state.lock`.
        let delta_upper = unsafe { &*state.delta_upper.get() };
        let mut delta_buffered = None;
        for (mut off, mut rem) in ranges {
            while rem > 0 {
                let want = (rem.min(SPARSE_BLOCK_BYTES)) as usize;
                read_handle_exact(base_handle.0, off as i64, &mut buf[..want])?;
                write_delta_slice(
                    filter,
                    instance,
                    file_object,
                    delta_upper,
                    &mut delta_buffered,
                    off as i64,
                    &buf[..want],
                )?;
                let _ = bitmap.mark_range_dirty(off, want as u64);
                off += want as u64;
                rem -= want as u64;
            }
        }
    }
    state.fully_materialized.store(true, Ordering::Release);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_block_to_delta(
    base_handle: *mut c_void,
    filter: *mut c_void,
    instance: *mut c_void,
    file_object: *mut c_void,
    delta_upper: &[u16],
    delta_buffered: &mut Option<FltCachedFile>,
    blk_idx: u64,
    base_size: u64,
    buf: &mut [u8],
) -> Result<(), NtStatus> {
    let blk_off = blk_idx * SPARSE_BLOCK_BYTES;
    let want = base_size.saturating_sub(blk_off).min(SPARSE_BLOCK_BYTES) as usize;
    if want == 0 {
        return Ok(());
    }
    read_handle_exact(base_handle, blk_off as i64, &mut buf[..want])?;
    write_delta_slice(
        filter,
        instance,
        file_object,
        delta_upper,
        delta_buffered,
        blk_off as i64,
        &buf[..want],
    )
}

pub(super) fn read_handle_exact(
    handle: *mut c_void,
    mut offset: i64,
    dst: &mut [u8],
) -> Result<(), NtStatus> {
    let mut pos = 0usize;
    while pos < dst.len() {
        let want = (dst.len() - pos).min(CHUNK_BYTES) as u32;
        let mut iosb = super::super::ffi::IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: `handle` is an open kernel read handle; `dst` slice is resident.
        let st = unsafe {
            ZwReadFile(
                handle,
                null_mut(),
                null(),
                null_mut(),
                &mut iosb,
                dst[pos..pos + want as usize].as_mut_ptr().cast(),
                want,
                &offset,
                null(),
            )
        };
        if st == STATUS_END_OF_FILE || (st >= 0 && iosb.information == 0) {
            dst[pos..].fill(0);
            return Ok(());
        }
        if st < 0 {
            return Err(st);
        }
        let got = iosb.information.min(want as usize);
        pos += got;
        offset += got as i64;
    }
    Ok(())
}

pub(super) fn write_handle_exact(
    handle: *mut c_void,
    mut offset: i64,
    src: &[u8],
) -> Result<(), NtStatus> {
    let mut pos = 0usize;
    while pos < src.len() {
        let want = (src.len() - pos).min(CHUNK_BYTES) as u32;
        let mut iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: `handle` is an open writable kernel file handle; `src` slice is resident.
        let st = unsafe {
            ZwWriteFile(
                handle,
                null_mut(),
                null(),
                null_mut(),
                &mut iosb,
                src[pos..pos + want as usize].as_ptr().cast(),
                want,
                &offset,
                null(),
            )
        };
        if st < 0 {
            return Err(st);
        }
        let wrote = iosb.information.min(want as usize);
        if wrote == 0 {
            return Err(STATUS_UNEXPECTED_IO_ERROR);
        }
        pos += wrote;
        offset += wrote as i64;
    }
    Ok(())
}

pub(super) fn is_no_intermediate_buffering(file_object: *mut c_void) -> bool {
    if file_object.is_null() {
        return false;
    }
    // SAFETY: `file_object` is a valid `FILE_OBJECT` during pre-op callbacks.
    let flags = unsafe { (*file_object.cast::<FileObjectHeader>()).flags };
    (flags & FO_NO_INTERMEDIATE_BUFFERING) != 0
}

pub(super) fn open_delta_buffered(
    filter: *mut c_void,
    instance: *mut c_void,
    delta_upper: &[u16],
) -> Result<FltCachedFile, NtStatus> {
    if filter.is_null() || instance.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    with_nt_object_attributes(delta_upper, Err(STATUS_INVALID_PARAMETER), |oa| {
        let mut iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        let mut handle: *mut c_void = null_mut();
        let mut file_object: *mut c_void = null_mut();
        // SAFETY: Opens a cached `FILE_OBJECT` strictly below `instance`, ignoring user share locks
        // so `FltReadFile`/`FltWriteFile` never re-enter `holt.sys` or fail sector alignment.
        let st = unsafe {
            FltCreateFileEx(
                filter,
                instance,
                &mut handle,
                &mut file_object,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE,
                oa,
                &mut iosb,
                null(),
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_VALID_FLAGS,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                null_mut(),
                0,
                IO_IGNORE_SHARE_ACCESS_CHECK,
            )
        };
        if st < 0 || handle.is_null() || file_object.is_null() {
            if !file_object.is_null() {
                // SAFETY: Releases partial `FILE_OBJECT` ref on error.
                unsafe { ObfDereferenceObject(file_object) };
            }
            if !handle.is_null() {
                // SAFETY: Closes partial kernel handle on error.
                unsafe { FltClose(handle) };
            }
            Err(if st < 0 { st } else { STATUS_INVALID_PARAMETER })
        } else {
            Ok(FltCachedFile {
                handle,
                file_object,
            })
        }
    })
}

pub(super) fn write_delta_slice(
    filter: *mut c_void,
    instance: *mut c_void,
    file_object: *mut c_void,
    delta_upper: &[u16],
    cached_buffered: &mut Option<FltCachedFile>,
    offset: i64,
    src: &[u8],
) -> Result<(), NtStatus> {
    let target_fo = if is_no_intermediate_buffering(file_object) {
        if cached_buffered.is_none() {
            *cached_buffered = Some(open_delta_buffered(filter, instance, delta_upper)?);
        }
        cached_buffered.as_ref().expect("opened above").file_object
    } else {
        file_object
    };

    let mut pos = 0usize;
    let mut cur_off = offset;
    while pos < src.len() {
        let chunk_len = (src.len() - pos).min(CHUNK_BYTES) as u32;
        let mut written = 0u32;
        // SAFETY: Targets Delta below our altitude (`FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET`).
        let st = unsafe {
            FltWriteFile(
                instance,
                target_fo,
                &cur_off,
                chunk_len,
                src[pos..].as_ptr().cast(),
                FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                &mut written,
                null(),
                null_mut(),
            )
        };
        if st < 0 {
            return Err(st);
        }
        if written == 0 {
            return Err(STATUS_UNEXPECTED_IO_ERROR);
        }
        pos += written as usize;
        cur_off += written as i64;
    }
    Ok(())
}

pub(super) fn lock_and_map_read_buffer(
    data: *mut FltCallbackData,
    cb: &mut FltCallbackData,
    rw: &FltReadWriteParams,
) -> Option<*mut u8> {
    if rw.mdl_address.is_null() {
        if rw.buffer.is_null() {
            return None;
        }
        // SAFETY: Valid `PFLT_CALLBACK_DATA` at `PASSIVE_LEVEL`.
        if unsafe { FltLockUserBuffer(data) } < 0 {
            return None;
        }
    }
    // SAFETY: Re-read `mdl_address` after `FltLockUserBuffer`.
    let rw_after =
        unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltReadWriteParams) };
    if !rw_after.mdl_address.is_null() {
        // SAFETY: Locked MDL owned by `FltMgr` for this I/O operation.
        return unsafe { map_mdl_safe(rw_after.mdl_address) };
    }
    if !rw_after.buffer.is_null() {
        return Some(rw_after.buffer.cast::<u8>());
    }
    None
}

pub(super) fn advance_sync_byte_offset(file_object: *mut c_void, read_off: u64, bytes_read: usize) {
    if file_object.is_null() {
        return;
    }
    // SAFETY: `file_object` is a valid `FILE_OBJECT` in `PreRead`.
    let fo = unsafe { &mut *file_object.cast::<FileObjectHeader>() };
    if (fo.flags & FO_SYNCHRONOUS_IO) != 0 {
        fo.current_byte_offset = (read_off + bytes_read as u64) as i64;
    }
}

#[inline]
pub(super) fn complete_err(cb: &mut FltCallbackData, status: NtStatus) -> i32 {
    cb.io_status.status = status;
    cb.io_status.information = 0;
    FLT_PREOP_COMPLETE
}

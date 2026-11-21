//! `FltMgr` `PreCreate` enforcement for NTFS/ReFS mount policies, NPFS named
//! pipes (firewall + per-box namespacing), and HID device allowlisting.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null_mut, slice_from_raw_parts};

use holt_abi::MountMode;
use holt_vfs_core::{CanonicalNtPath, PipeAction, classify_named_pipe_for_box};

use super::ffi::{
    FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE,
    FLT_FILE_NAME_NORMALIZED, FLT_FILE_NAME_OPENED, FLT_FILE_NAME_QUERY_DEFAULT,
    FLT_PREOP_COMPLETE, FLT_PREOP_SUCCESS_NO_CALLBACK, FltCallbackData, FltFileNameInformation,
    FltGetFileNameInformation, FltRelatedObjects, FltReleaseFileNameInformation, IO_REPARSE,
    IoReplaceFileObjectName, PsGetCurrentProcessId, STATUS_ACCESS_DENIED,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_REPARSE, WRITE_ACCESS_MASK,
};
use super::state::BOX_TABLE;

const HID_DEVICE_PREFIX_UPPER: [u16; 3] = [b'H' as u16, b'I' as u16, b'D' as u16];

/// `IRP_MJ_CREATE` and `IRP_MJ_CREATE_NAMED_PIPE` pre-operation callback.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_create(
    data: *mut FltCallbackData,
    _flt_objects: *const FltRelatedObjects,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for the duration of `PreCreate`.
    let cb = unsafe { &mut *data };
    // Never intercept kernel-mode opens (`KernelMode == 0`).
    if cb.requestor_mode == 0 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Fast-path exit for non-sandboxed host processes (~20ns shared spinlock).
    // SAFETY: Callable at PASSIVE_LEVEL.
    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some(box_id) = BOX_TABLE.box_id_for_pid(pid) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    let mut name_info: *mut FltFileNameInformation = null_mut();
    // SAFETY: Running at PASSIVE_LEVEL with valid `PFLT_CALLBACK_DATA`.
    let mut st = unsafe {
        FltGetFileNameInformation(
            data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &mut name_info,
        )
    };
    if st < 0 || name_info.is_null() {
        // Fallback to `OPENED` for non-normalized namespaces such as `\Device\NamedPipe\*`.
        // SAFETY: Running at PASSIVE_LEVEL with valid `PFLT_CALLBACK_DATA`.
        st = unsafe {
            FltGetFileNameInformation(
                data,
                FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
                &mut name_info,
            )
        };
    }
    if st < 0 || name_info.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    let decision = {
        // SAFETY: `name_info` is non-null and valid until `FltReleaseFileNameInformation`.
        let name_us = unsafe { (*name_info).name };
        let units_len = (name_us.length / 2) as usize;
        if name_us.buffer.is_null() || units_len == 0 {
            None
        } else {
            // SAFETY: `name_us.buffer` points to `units_len` resident UTF-16 code units.
            let slice = unsafe { &*slice_from_raw_parts(name_us.buffer, units_len) };
            CanonicalNtPath::parse_utf16(slice).ok()
        }
    };

    // SAFETY: Releases the exact `FLT_FILE_NAME_INFORMATION` acquired above.
    unsafe { FltReleaseFileNameInformation(name_info) };

    let Some(canonical) = decision else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    // Named Pipe (`\Device\NamedPipe\*`) firewall + per-box namespace isolation.
    match classify_named_pipe_for_box(&canonical, &box_id) {
        PipeAction::DenyHostAgent => {
            BOX_TABLE.record_denied_open(pid);
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        PipeAction::PassThrough => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        PipeAction::Reparse(target_utf16) => return reparse_create(cb, &target_utf16),
        PipeAction::NotANamedPipe => {}
    }

    // HID device allowlist gate for `\Device\Hid*`.
    if canonical
        .device_name()
        .starts_with(&HID_DEVICE_PREFIX_UPPER)
    {
        let canonical_units = canonical_device_path_utf16(&canonical);
        if !BOX_TABLE.is_hid_path_allowed(pid, &canonical_units) {
            BOX_TABLE.record_blocked_hid(pid);
            cb.io_status.status = STATUS_ACCESS_DENIED;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Filesystem mount policy lookup.
    let Some(res) = BOX_TABLE.lookup_path_for_pid(pid, &canonical) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    match res.mode {
        MountMode::Deny => {
            BOX_TABLE.record_denied_open(pid);
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            FLT_PREOP_COMPLETE
        }
        MountMode::ReadOnly | MountMode::OverlayCoW => {
            if is_write_intent(cb) {
                BOX_TABLE.record_denied_open(pid);
                cb.io_status.status = STATUS_ACCESS_DENIED;
                cb.io_status.information = 0;
                FLT_PREOP_COMPLETE
            } else {
                FLT_PREOP_SUCCESS_NO_CALLBACK
            }
        }
        MountMode::DirectRw => FLT_PREOP_SUCCESS_NO_CALLBACK,
    }
}

/// Replaces `FileObject->FileName` with `new_path_utf16` and completes `PreCreate`
/// with `STATUS_REPARSE` (`IO_REPARSE`). Fails closed with `STATUS_ACCESS_DENIED`
/// on allocation or length overflow.
pub(crate) fn reparse_create(cb: &mut FltCallbackData, new_path_utf16: &[u16]) -> i32 {
    if cb.iopb.is_null() {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }
    let Some(byte_len) = new_path_utf16
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
    else {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    };
    // SAFETY: `cb.iopb` is valid for `PreCreate`.
    let file_object = unsafe { (*cb.iopb).target_file_object };
    if file_object.is_null() {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }

    // SAFETY: Running at PASSIVE_LEVEL in `PreCreate` with valid `PFILE_OBJECT`
    // and resident UTF-16 buffer `new_path_utf16` of `byte_len` bytes.
    let status = unsafe { IoReplaceFileObjectName(file_object, new_path_utf16.as_ptr(), byte_len) };
    if status < 0 {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }

    cb.io_status.status = STATUS_REPARSE;
    cb.io_status.information = IO_REPARSE;
    FLT_PREOP_COMPLETE
}

pub(crate) fn canonical_device_path_utf16(canonical: &CanonicalNtPath) -> Vec<u16> {
    let prefix = b"\\DEVICE\\";
    let dev = canonical.device_name();
    let rel = canonical.relative_segments();
    let total = prefix.len() + dev.len() + rel.iter().map(|s| s.len() + 1).sum::<usize>();
    let mut out = Vec::new();
    if out.try_reserve_exact(total).is_err() {
        return out;
    }
    for &b in prefix {
        out.push(b as u16);
    }
    out.extend_from_slice(dev);
    for seg in rel {
        out.push(b'\\' as u16);
        out.extend_from_slice(seg);
    }
    out
}

fn is_write_intent(cb: &FltCallbackData) -> bool {
    if cb.iopb.is_null() {
        return false;
    }
    // SAFETY: `iopb` is a valid `PFLT_IO_PARAMETER_BLOCK` for `IRP_MJ_CREATE`.
    let params = unsafe { &(*cb.iopb).create_params };
    let disposition = (params.options >> 24) & 0xFF;
    let create_options = params.options & 0x00FF_FFFF;

    if matches!(
        disposition,
        FILE_SUPERSEDE | FILE_CREATE | FILE_OVERWRITE | FILE_OVERWRITE_IF
    ) || (create_options & FILE_DELETE_ON_CLOSE) != 0
    {
        return true;
    }

    if !params.security_context.is_null() {
        // SAFETY: `security_context` is valid for `IRP_MJ_CREATE`.
        let access = unsafe { (*params.security_context).desired_access };
        if (access & WRITE_ACCESS_MASK) != 0 {
            return true;
        }
    }
    false
}

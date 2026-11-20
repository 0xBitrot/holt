//! `FltMgr` `PreCreate` enforcement for NTFS/ReFS mount policies and NPFS named pipes.

use core::ffi::c_void;
use core::ptr::{null_mut, slice_from_raw_parts};

use holt_abi::MountMode;
use holt_vfs_core::{CanonicalNtPath, PipeDecision, classify_named_pipe};

use super::ffi::{
    FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE,
    FLT_FILE_NAME_NORMALIZED, FLT_FILE_NAME_OPENED, FLT_FILE_NAME_QUERY_DEFAULT,
    FLT_PREOP_COMPLETE, FLT_PREOP_SUCCESS_NO_CALLBACK, FltCallbackData, FltFileNameInformation,
    FltGetFileNameInformation, FltRelatedObjects, FltReleaseFileNameInformation,
    PsGetCurrentProcessId, STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_NOT_FOUND, WRITE_ACCESS_MASK,
};
use super::state::BOX_TABLE;

/// `IRP_MJ_CREATE` pre-operation callback.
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
    if !BOX_TABLE.is_pid_sandboxed(pid) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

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

    // Named Pipe (`\Device\NamedPipe\*`) firewall.
    match classify_named_pipe(&canonical) {
        PipeDecision::DenyHostAgent => {
            BOX_TABLE.record_denied_open(pid);
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        PipeDecision::Allow => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        PipeDecision::NotANamedPipe => {}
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

//! `FltMgr` `PreCreate` and `PreSetInformation` enforcement for NTFS/ReFS mount
//! policies (`Deny`, `ReadOnly`, `OverlayCoW`, `DirectRw`), NPFS named pipes
//! (firewall + per-box namespacing), and HID device allowlisting.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::{null_mut, slice_from_raw_parts};

use holt_abi::{MountMode, POLICY_NODE_FLAG_NO_SYMLINK};
use holt_vfs_core::{
    CanonicalNtPath, DeltaPathMatch, PipeAction, canonical_nt_utf16, classify_delta_path,
    classify_mailslot_path, classify_named_pipe_for_box,
};

use super::cow;
use super::ffi::{
    FILE_ALLOCATION_INFORMATION_CLASS, FILE_CREATE, FILE_DELETE_ON_CLOSE,
    FILE_DISPOSITION_INFORMATION_CLASS, FILE_DISPOSITION_INFORMATION_EX_CLASS,
    FILE_END_OF_FILE_INFORMATION_CLASS, FILE_LINK_INFORMATION_BYPASS_CLASS,
    FILE_LINK_INFORMATION_CLASS, FILE_LINK_INFORMATION_EX_BYPASS_CLASS,
    FILE_LINK_INFORMATION_EX_CLASS, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF,
    FILE_RENAME_INFORMATION_BYPASS_CLASS, FILE_RENAME_INFORMATION_CLASS,
    FILE_RENAME_INFORMATION_EX_BYPASS_CLASS, FILE_RENAME_INFORMATION_EX_CLASS, FILE_SUPERSEDE,
    FLT_FILE_NAME_NORMALIZED, FLT_FILE_NAME_OPENED, FLT_FILE_NAME_QUERY_DEFAULT,
    FLT_PREOP_COMPLETE, FLT_PREOP_SUCCESS_NO_CALLBACK, FSCTL_SET_REPARSE_POINT,
    FSCTL_SET_REPARSE_POINT_EX, FileEndOfFileInformation, FileRenameInformationHeader,
    FltCallbackData, FltFileNameInformation, FltFileSystemControlBufferedParams,
    FltGetDestinationFileNameInformation, FltGetFileNameInformation, FltRelatedObjects,
    FltReleaseFileNameInformation, FltSetCallbackDataDirty, FltSetFileInformationParams,
    IO_REPARSE, IRP_MN_USER_FS_REQUEST, IoReplaceFileObjectName, NtStatus, PsGetCurrentProcessId,
    STATUS_ACCESS_DENIED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_REPARSE, WRITE_ACCESS_MASK,
};
use super::flt_overlay::{
    defer_sparse_resize, handle_overlay_cow_create, handle_overlay_disposition, handle_pre_rename,
    track_delta_open,
};
use super::sparse;
use super::state::BOX_TABLE;

pub use super::flt_overlay::{
    DeltaStreamContext, on_post_cleanup, on_post_create, on_post_set_information, on_pre_cleanup,
    on_stream_context_cleanup,
};
pub(crate) use super::flt_overlay::{any_sparse_streams, existing_stream_context};

const HID_DEVICE_PREFIX_UPPER: [u16; 3] = [b'H' as u16, b'I' as u16, b'D' as u16];
const SL_OPEN_TARGET_DIRECTORY: u8 = 0x04;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_READ_DATA_ACCESS: u32 = 0x0000_0001;
const NON_DELETE_WRITE_MASK: u32 = WRITE_ACCESS_MASK & !DELETE_ACCESS;
/// `SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_TRAVERSE`: strictly attribute-only
/// open mask allowed on ancestors of mounted paths (e.g., `C:\` for `GetFileAttributesW`
/// and `GetDiskFreeSpaceExW`) without permitting `FILE_LIST_DIRECTORY` or reads/writes.
const ANCESTOR_STAT_ACCESS_MASK: u32 = 0x0010_00A0;

#[inline]
pub(super) fn complete_with(cb: &mut FltCallbackData, status: NtStatus) -> i32 {
    cb.io_status.status = status;
    cb.io_status.information = 0;
    FLT_PREOP_COMPLETE
}

#[inline]
pub(super) fn deny_with(cb: &mut FltCallbackData, pid: u32, status: NtStatus) -> i32 {
    BOX_TABLE.record_denied_open(pid);
    complete_with(cb, status)
}

/// `IRP_MJ_CREATE`, `IRP_MJ_CREATE_NAMED_PIPE`, and `IRP_MJ_CREATE_MAILSLOT` pre-operation callback.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_create(
    data: *mut FltCallbackData,
    _flt_objects: *const FltRelatedObjects,
    completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for the duration of `PreCreate`.
    let cb = unsafe { &mut *data };
    // `IopOpenLinkOrRenameTarget` issues `SL_OPEN_TARGET_DIRECTORY` from KernelMode
    // on behalf of user-mode `FileRenameInformation`/`FileLinkInformation`. Intercept
    // that case so `ParentOfTarget` reparses into Delta; skip all other kernel I/O.
    let is_target_dir_open = !cb.iopb.is_null()
        && (unsafe { (*cb.iopb).operation_flags } & SL_OPEN_TARGET_DIRECTORY) != 0;
    if cb.requestor_mode == 0 && !is_target_dir_open {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Fast-path exit for non-sandboxed host processes.
    // SAFETY: Callable at PASSIVE_LEVEL.
    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some((box_id, box_root_upper)) = BOX_TABLE.box_context_for_pid(pid) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    // A confined open whose target cannot be named cannot be classified
    // against the mount policy, so it is denied rather than passed through.
    let Some(canonical) = (if is_target_dir_open {
        query_opened_canonical_path(data)
    } else {
        query_canonical_path(data)
    }) else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };

    // Named Pipe (`\Device\NamedPipe\*`) firewall + per-box namespace isolation.
    match classify_named_pipe_for_box(&canonical, &box_id) {
        PipeAction::DenyHostAgent => return deny_with(cb, pid, STATUS_OBJECT_NAME_NOT_FOUND),
        PipeAction::PassThrough => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        PipeAction::Reparse(target_utf16) => return reparse_create(cb, &target_utf16),
        PipeAction::NotANamedPipe => {}
    }

    let Some(canonical_upper) = canonical_nt_utf16(&canonical) else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };

    // Mailslot (`\Device\Mailslot\*`) firewall + per-box namespace isolation.
    match classify_mailslot_path(&canonical_upper, box_id) {
        PipeAction::DenyHostAgent => return deny_with(cb, pid, STATUS_OBJECT_NAME_NOT_FOUND),
        PipeAction::PassThrough => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        PipeAction::Reparse(target_utf16) => return reparse_create(cb, &target_utf16),
        PipeAction::NotANamedPipe => {}
    }

    // HID device allowlist gate for `\Device\Hid*`.
    if canonical
        .device_name()
        .starts_with(&HID_DEVICE_PREFIX_UPPER)
    {
        if !BOX_TABLE.is_hid_path_allowed(pid, &canonical_upper) {
            BOX_TABLE.record_blocked_hid(pid);
            return complete_with(cb, STATUS_ACCESS_DENIED);
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Delta root anti-loop and cross-box isolation check.
    match classify_delta_path(&canonical, &box_root_upper) {
        DeltaPathMatch::OwnBoxDelta { base_canonical } => {
            let Some(base_upper) = base_canonical else {
                return deny_with(cb, pid, STATUS_ACCESS_DENIED);
            };
            let Ok(base_path) = CanonicalNtPath::parse_utf16(&base_upper) else {
                return deny_with(cb, pid, STATUS_ACCESS_DENIED);
            };
            let Some(res) = BOX_TABLE.lookup_path_for_pid(pid, &base_path) else {
                return deny_with(cb, pid, STATUS_ACCESS_DENIED);
            };
            if res.mode != MountMode::OverlayCoW {
                return deny_with(cb, pid, STATUS_ACCESS_DENIED);
            }
            return track_delta_open(
                cb,
                completion_context,
                pid,
                box_id,
                base_upper,
                canonical_upper,
            );
        }
        DeltaPathMatch::OtherBoxDelta => return deny_with(cb, pid, STATUS_OBJECT_NAME_NOT_FOUND),
        DeltaPathMatch::NotInDelta => {}
    }

    // Filesystem mount policy + CoW lookup in a single shared spinlock pass.
    let Some((res, cow_state, is_mount_ancestor)) =
        BOX_TABLE.lookup_path_and_cow(pid, &canonical, &canonical_upper)
    else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };

    match res.mode {
        MountMode::Deny => {
            if is_mount_ancestor && is_attribute_only_open(cb) {
                FLT_PREOP_SUCCESS_NO_CALLBACK
            } else {
                deny_with(cb, pid, STATUS_OBJECT_NAME_NOT_FOUND)
            }
        }
        MountMode::ReadOnly => {
            if is_write_intent(cb) {
                deny_with(cb, pid, STATUS_ACCESS_DENIED)
            } else if create_intent_fields(cb).0 == FILE_OPEN_IF {
                if !cow::probe_exists(&canonical_upper) {
                    return deny_with(cb, pid, STATUS_ACCESS_DENIED);
                }
                clamp_open_if_to_open(cb);
                FLT_PREOP_SUCCESS_NO_CALLBACK
            } else {
                FLT_PREOP_SUCCESS_NO_CALLBACK
            }
        }
        MountMode::OverlayCoW => handle_overlay_cow_create(
            cb,
            pid,
            &box_root_upper,
            &canonical,
            canonical_upper,
            cow_state,
            is_target_dir_open,
        ),
        MountMode::DirectRw => FLT_PREOP_SUCCESS_NO_CALLBACK,
    }
}

/// `IRP_MJ_FILE_SYSTEM_CONTROL` pre-operation callback denying reparse point
/// creation (`FSCTL_SET_REPARSE_POINT*`) on non-writable or `NO_SYMLINK` mounts.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_fs_control(
    data: *mut FltCallbackData,
    _flt_objects: *const FltRelatedObjects,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for the duration of `PreFileSystemControl`.
    let cb = unsafe { &mut *data };
    if cb.requestor_mode == 0 || cb.iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `cb.iopb` is non-null.
    let minor = unsafe { (*cb.iopb).minor_function };
    if minor != IRP_MN_USER_FS_REQUEST {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `cb.iopb` holds `FileSystemControl.Buffered` at `create_params` offset.
    let fs_params = unsafe {
        &*(&(*cb.iopb).create_params as *const _ as *const FltFileSystemControlBufferedParams)
    };
    if !matches!(
        fs_params.fs_control_code,
        FSCTL_SET_REPARSE_POINT | FSCTL_SET_REPARSE_POINT_EX
    ) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: Callable at PASSIVE_LEVEL.
    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some((_box_id, box_root_upper)) = BOX_TABLE.box_context_for_pid(pid) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    let Some(canonical) = query_canonical_path(data) else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };
    let logical = match classify_delta_path(&canonical, &box_root_upper) {
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: Some(u),
        } => {
            let Ok(parsed) = CanonicalNtPath::parse_utf16(&u) else {
                return deny_with(cb, pid, STATUS_ACCESS_DENIED);
            };
            parsed
        }
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: None,
        }
        | DeltaPathMatch::OtherBoxDelta => return deny_with(cb, pid, STATUS_ACCESS_DENIED),
        DeltaPathMatch::NotInDelta => canonical,
    };

    let Some(res) = BOX_TABLE.lookup_path_for_pid(pid, &logical) else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };
    if res.mode != MountMode::DirectRw || (res.flags & POLICY_NODE_FLAG_NO_SYMLINK) != 0 {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    }
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

/// `IRP_MJ_SET_INFORMATION` pre-operation callback enforcing metadata-only
/// deletes (tombstones), cross-mount rename blocking, and hardlink prevention.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_set_information(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: `data` is valid for the duration of `PreSetInformation`.
    let cb = unsafe { &mut *data };
    if cb.requestor_mode == 0 || cb.iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: Callable at PASSIVE_LEVEL.
    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some((box_id, box_root_upper)) = BOX_TABLE.box_context_for_pid(pid) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    // SAFETY: `cb.iopb` points to a valid `FLT_IO_PARAMETER_BLOCK` for `IRP_MJ_SET_INFORMATION`;
    // `create_params` shares the exact union offset of `SetFileInformation`.
    let set_params =
        unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltSetFileInformationParams) };
    let info_class = set_params.file_information_class;
    if info_class == FILE_END_OF_FILE_INFORMATION_CLASS
        || info_class == FILE_ALLOCATION_INFORMATION_CLASS
    {
        if !any_sparse_streams() {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        if set_params.info_buffer.is_null()
            || (set_params.length as usize) < size_of::<FileEndOfFileInformation>()
        {
            return complete_with(cb, STATUS_INVALID_PARAMETER);
        }
        // SAFETY: `FileEndOfFileInformation` and `FileAllocationInformation` share a single 8-byte `i64`.
        let new_size =
            unsafe { (*set_params.info_buffer.cast::<FileEndOfFileInformation>()).end_of_file };
        let shrink_only = info_class == FILE_ALLOCATION_INFORMATION_CLASS;
        return match sparse::handle_pre_set_size(flt_objects, new_size, shrink_only) {
            Ok(Some(pending)) => defer_sparse_resize(cb, completion_context, pending),
            Ok(None) => FLT_PREOP_SUCCESS_NO_CALLBACK,
            Err(st) => complete_with(cb, st),
        };
    }
    if !matches!(
        info_class,
        FILE_LINK_INFORMATION_CLASS
            | FILE_LINK_INFORMATION_BYPASS_CLASS
            | FILE_LINK_INFORMATION_EX_CLASS
            | FILE_LINK_INFORMATION_EX_BYPASS_CLASS
            | FILE_DISPOSITION_INFORMATION_CLASS
            | FILE_DISPOSITION_INFORMATION_EX_CLASS
            | FILE_RENAME_INFORMATION_CLASS
            | FILE_RENAME_INFORMATION_BYPASS_CLASS
            | FILE_RENAME_INFORMATION_EX_CLASS
            | FILE_RENAME_INFORMATION_EX_BYPASS_CLASS
    ) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    let Some(canonical) = query_canonical_path(data) else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };

    // Resolve whether this handle points into the box's Delta layer or host Base.
    let (is_in_delta, base_canonical_path, base_upper, delta_upper) =
        match classify_delta_path(&canonical, &box_root_upper) {
            DeltaPathMatch::OwnBoxDelta {
                base_canonical: Some(base_u),
            } => {
                let Ok(parsed) = CanonicalNtPath::parse_utf16(&base_u) else {
                    return deny_with(cb, pid, STATUS_ACCESS_DENIED);
                };
                let need_delta_upper = matches!(
                    info_class,
                    FILE_DISPOSITION_INFORMATION_CLASS | FILE_DISPOSITION_INFORMATION_EX_CLASS
                ) && is_disposition_deleting(info_class, set_params);
                let delta_u = if need_delta_upper {
                    let Some(du) = canonical_nt_utf16(&canonical) else {
                        return complete_with(cb, STATUS_INSUFFICIENT_RESOURCES);
                    };
                    Some(du)
                } else {
                    None
                };
                (true, parsed, base_u, delta_u)
            }
            DeltaPathMatch::OwnBoxDelta {
                base_canonical: None,
            }
            | DeltaPathMatch::OtherBoxDelta => return deny_with(cb, pid, STATUS_ACCESS_DENIED),
            DeltaPathMatch::NotInDelta => {
                let Some(u) = canonical_nt_utf16(&canonical) else {
                    return deny_with(cb, pid, STATUS_ACCESS_DENIED);
                };
                (false, canonical, u, None)
            }
        };

    let Some(src_res) = BOX_TABLE.lookup_path_for_pid(pid, &base_canonical_path) else {
        return deny_with(cb, pid, STATUS_ACCESS_DENIED);
    };

    match info_class {
        // Block hardlink creation outside DirectRw mounts.
        FILE_LINK_INFORMATION_CLASS
        | FILE_LINK_INFORMATION_BYPASS_CLASS
        | FILE_LINK_INFORMATION_EX_CLASS
        | FILE_LINK_INFORMATION_EX_BYPASS_CLASS => {
            if src_res.mode != MountMode::DirectRw {
                return deny_with(cb, pid, STATUS_ACCESS_DENIED);
            }
            FLT_PREOP_SUCCESS_NO_CALLBACK
        }

        // Delete disposition (`DeleteFileW` / `RemoveDirectoryW`).
        FILE_DISPOSITION_INFORMATION_CLASS | FILE_DISPOSITION_INFORMATION_EX_CLASS => {
            let deleting = is_disposition_deleting(info_class, set_params);
            match src_res.mode {
                MountMode::Deny | MountMode::ReadOnly if deleting => {
                    deny_with(cb, pid, STATUS_ACCESS_DENIED)
                }
                MountMode::OverlayCoW => handle_overlay_disposition(
                    cb,
                    flt_objects,
                    completion_context,
                    box_id,
                    &box_root_upper,
                    is_in_delta,
                    delta_upper,
                    base_upper,
                    deleting,
                ),
                _ => FLT_PREOP_SUCCESS_NO_CALLBACK,
            }
        }

        // Rename (`MoveFileExW` / `SetFileInformationByHandle(FileRenameInfo)`).
        FILE_RENAME_INFORMATION_CLASS
        | FILE_RENAME_INFORMATION_BYPASS_CLASS
        | FILE_RENAME_INFORMATION_EX_CLASS
        | FILE_RENAME_INFORMATION_EX_BYPASS_CLASS => handle_pre_rename(
            cb,
            flt_objects,
            completion_context,
            set_params,
            pid,
            &box_root_upper,
            src_res.mode,
            is_in_delta,
            &base_canonical_path,
            base_upper,
        ),

        _ => FLT_PREOP_SUCCESS_NO_CALLBACK,
    }
}

fn extract_slice_leaf(slice: &[u16]) -> Vec<u16> {
    let trimmed = match slice.iter().rposition(|&c| c != b'\\' as u16) {
        Some(end) => &slice[..=end],
        None => return Vec::new(),
    };
    let leaf = match trimmed.iter().rposition(|&c| c == b'\\' as u16) {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    };
    let mut out = Vec::new();
    if out.try_reserve_exact(leaf.len()).is_ok() {
        out.extend_from_slice(leaf);
    }
    out
}

/// Extracts the final path component from `TargetFileObject->FileName` (offset `0x58`).
pub(super) fn extract_file_object_leaf(cb: &FltCallbackData) -> Vec<u16> {
    if cb.iopb.is_null() {
        return Vec::new();
    }
    // SAFETY: `cb.iopb` is valid in `PreCreate`.
    let file_object = unsafe { (*cb.iopb).target_file_object };
    if file_object.is_null() {
        return Vec::new();
    }
    // SAFETY: `FileName` (`UNICODE_STRING`) sits at byte offset `0x58` in `FILE_OBJECT` on x64.
    let us = unsafe {
        &*(file_object
            .cast::<u8>()
            .add(0x58)
            .cast::<super::ffi::UnicodeString>())
    };
    let units_len = (us.length / 2) as usize;
    if us.buffer.is_null() || units_len == 0 {
        return Vec::new();
    }
    // SAFETY: `us.buffer` holds `units_len` UTF-16 code units during `PreCreate`.
    let slice = unsafe { &*slice_from_raw_parts(us.buffer, units_len) };
    extract_slice_leaf(slice)
}

fn parse_and_release_name_info(info: *mut FltFileNameInformation) -> Option<CanonicalNtPath> {
    if info.is_null() {
        return None;
    }
    // SAFETY: `info` is non-null and valid until `FltReleaseFileNameInformation`.
    let name_us = unsafe { (*info).name };
    let units_len = (name_us.length / 2) as usize;
    let parsed = if name_us.buffer.is_null() || units_len == 0 {
        None
    } else {
        // SAFETY: `name_us.buffer` points to `units_len` resident UTF-16 code units.
        let slice = unsafe { &*slice_from_raw_parts(name_us.buffer, units_len) };
        CanonicalNtPath::parse_utf16(slice).ok()
    };
    // SAFETY: Releases the exact `FLT_FILE_NAME_INFORMATION` acquired by `FltMgr`.
    unsafe { FltReleaseFileNameInformation(info) };
    parsed
}

fn query_opened_canonical_path(data: *mut FltCallbackData) -> Option<CanonicalNtPath> {
    let mut name_info: *mut FltFileNameInformation = null_mut();
    // On `SL_OPEN_TARGET_DIRECTORY`, `FLT_FILE_NAME_NORMALIZED` strips the leaf
    // rename target name; `FLT_FILE_NAME_OPENED` preserves it for `STATUS_REPARSE`.
    // SAFETY: Running at PASSIVE_LEVEL with valid `PFLT_CALLBACK_DATA`.
    let st = unsafe {
        FltGetFileNameInformation(
            data,
            FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
            &mut name_info,
        )
    };
    if st < 0 || name_info.is_null() {
        return None;
    }
    parse_and_release_name_info(name_info)
}

pub(crate) fn query_canonical_path(data: *mut FltCallbackData) -> Option<CanonicalNtPath> {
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
        return None;
    }
    parse_and_release_name_info(name_info)
}

pub(super) fn query_rename_destination(
    cb: &FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    set_params: &FltSetFileInformationParams,
) -> Option<(CanonicalNtPath, Vec<u16>)> {
    let name_offset = offset_of!(FileRenameInformationHeader, file_name);
    if flt_objects.is_null()
        || set_params.info_buffer.is_null()
        || (set_params.length as usize) < name_offset
    {
        return None;
    }
    // SAFETY: `set_params.info_buffer` is validated by I/O Manager for `set_params.length` bytes.
    let hdr = unsafe { &*set_params.info_buffer.cast::<FileRenameInformationHeader>() };
    let name_bytes = hdr.file_name_length as usize;
    let total_needed = name_offset.checked_add(name_bytes)?;
    if name_bytes == 0 || (name_bytes & 1) != 0 || total_needed > set_params.length as usize {
        return None;
    }
    // SAFETY: `FileName` starts at byte offset 20 inside `FILE_RENAME_INFORMATION`.
    let name_ptr = unsafe {
        set_params
            .info_buffer
            .cast::<u8>()
            .add(name_offset)
            .cast::<u16>()
    };
    // SAFETY: `cb.iopb` and `flt_objects` are valid for `PreSetInformation`.
    let (instance, file_object) =
        unsafe { ((*flt_objects).instance, (*cb.iopb).target_file_object) };
    if instance.is_null() || file_object.is_null() {
        return None;
    }

    let mut dst_info: *mut FltFileNameInformation = null_mut();
    // SAFETY: PASSIVE_LEVEL with valid instance, file object, and bounded UTF-16 filename.
    let st = unsafe {
        FltGetDestinationFileNameInformation(
            instance,
            file_object,
            hdr.root_directory,
            name_ptr,
            hdr.file_name_length,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &mut dst_info,
        )
    };
    if st < 0 || dst_info.is_null() {
        return None;
    }
    // Extract original-case leaf before `parse_and_release_name_info` folds case.
    // SAFETY: `dst_info` is valid until `parse_and_release_name_info` releases it.
    let name_us = unsafe { (*dst_info).name };
    let orig_leaf = if !name_us.buffer.is_null() && name_us.length >= 2 {
        // SAFETY: `name_us.buffer` holds `(name_us.length / 2)` UTF-16 code units.
        let slice =
            unsafe { &*slice_from_raw_parts(name_us.buffer, (name_us.length / 2) as usize) };
        extract_slice_leaf(slice)
    } else {
        Vec::new()
    };
    let parsed = parse_and_release_name_info(dst_info)?;
    if orig_leaf.is_empty() {
        return None;
    }
    Some((parsed, orig_leaf))
}

fn is_disposition_deleting(info_class: u32, set_params: &FltSetFileInformationParams) -> bool {
    if set_params.info_buffer.is_null() {
        return false;
    }
    if info_class == FILE_DISPOSITION_INFORMATION_CLASS && set_params.length >= 1 {
        // SAFETY: `FILE_DISPOSITION_INFORMATION` is a 1-byte `BOOLEAN DeleteFile`.
        return unsafe { *set_params.info_buffer.cast::<u8>() } != 0;
    }
    if info_class == FILE_DISPOSITION_INFORMATION_EX_CLASS && set_params.length >= 4 {
        // SAFETY: `FILE_DISPOSITION_INFORMATION_EX` starts with `ULONG Flags` (bit 0 = DELETE).
        return (unsafe { *set_params.info_buffer.cast::<u32>() } & 1) != 0;
    }
    false
}

/// Replaces `FileObject->FileName` with `new_path_utf16` and completes `PreCreate`
/// with `STATUS_REPARSE` (`IO_REPARSE`). Fails closed with `STATUS_ACCESS_DENIED`
/// on allocation or length overflow.
pub(crate) fn reparse_create(cb: &mut FltCallbackData, new_path_utf16: &[u16]) -> i32 {
    if cb.iopb.is_null() {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    }
    let Some(byte_len) = new_path_utf16
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
    else {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    };
    // SAFETY: `cb.iopb` is valid for `PreCreate`.
    let file_object = unsafe { (*cb.iopb).target_file_object };
    if file_object.is_null() {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    }

    // SAFETY: Running at PASSIVE_LEVEL in `PreCreate` with valid `PFILE_OBJECT`
    // and resident UTF-16 buffer `new_path_utf16` of `byte_len` bytes.
    let status = unsafe { IoReplaceFileObjectName(file_object, new_path_utf16.as_ptr(), byte_len) };
    if status < 0 {
        return complete_with(cb, STATUS_ACCESS_DENIED);
    }

    cb.io_status.status = STATUS_REPARSE;
    cb.io_status.information = IO_REPARSE;
    FLT_PREOP_COMPLETE
}

pub(crate) fn canonical_device_path_utf16(canonical: &CanonicalNtPath) -> Vec<u16> {
    canonical_nt_utf16(canonical).unwrap_or_default()
}

pub(super) fn create_intent_fields(cb: &FltCallbackData) -> (u32, u32, u32) {
    if cb.iopb.is_null() {
        return (FILE_OPEN, 0, 0);
    }
    // SAFETY: `iopb` is a valid `PFLT_IO_PARAMETER_BLOCK` for `IRP_MJ_CREATE`.
    let params = unsafe { &(*cb.iopb).create_params };
    let disposition = (params.options >> 24) & 0xFF;
    let create_options = params.options & 0x00FF_FFFF;
    let desired_access = if !params.security_context.is_null() {
        // SAFETY: `security_context` is valid for `IRP_MJ_CREATE`.
        unsafe { (*params.security_context).desired_access }
    } else {
        0
    };
    (disposition, create_options, desired_access)
}

pub(super) fn is_delete_only_open(disposition: u32, desired_access: u32) -> bool {
    disposition == FILE_OPEN
        && (desired_access & DELETE_ACCESS) != 0
        && (desired_access & (NON_DELETE_WRITE_MASK | FILE_READ_DATA_ACCESS)) == 0
}

pub(super) fn clamp_open_if_to_open(cb: &mut FltCallbackData) {
    if cb.iopb.is_null() {
        return;
    }
    // SAFETY: `cb.iopb` is valid in `PreCreate`.
    unsafe {
        let opts = &mut (*cb.iopb).create_params.options;
        if ((*opts >> 24) & 0xFF) == FILE_OPEN_IF {
            *opts = (FILE_OPEN << 24) | (*opts & 0x00FF_FFFF);
            FltSetCallbackDataDirty(cb as *mut FltCallbackData);
        }
    }
}

pub(super) fn is_attribute_only_open(cb: &FltCallbackData) -> bool {
    let (disposition, create_options, desired_access) = create_intent_fields(cb);
    disposition == FILE_OPEN
        && (create_options & FILE_DELETE_ON_CLOSE) == 0
        && (desired_access & !ANCESTOR_STAT_ACCESS_MASK) == 0
}

pub(super) fn is_write_intent(cb: &FltCallbackData) -> bool {
    let (disposition, create_options, desired_access) = create_intent_fields(cb);
    matches!(
        disposition,
        FILE_SUPERSEDE | FILE_CREATE | FILE_OVERWRITE | FILE_OVERWRITE_IF
    ) || (create_options & FILE_DELETE_ON_CLOSE) != 0
        || (desired_access & WRITE_ACCESS_MASK) != 0
}

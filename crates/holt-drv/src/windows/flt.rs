//! `FltMgr` `PreCreate` and `PreSetInformation` enforcement for NTFS/ReFS mount
//! policies (`Deny`, `ReadOnly`, `OverlayCoW`, `DirectRw`), NPFS named pipes
//! (firewall + per-box namespacing), and HID device allowlisting.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::offset_of;
use core::ptr::{null_mut, slice_from_raw_parts};

use holt_abi::MountMode;
use holt_vfs_core::{
    CanonicalNtPath, DeltaPathMatch, PipeAction, canonical_nt_utf16, classify_delta_path,
    classify_named_pipe_for_box, map_base_to_delta,
};

use super::cow;
use super::ffi::{
    FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_INFORMATION_CLASS,
    FILE_DISPOSITION_INFORMATION_EX_CLASS, FILE_LINK_INFORMATION_BYPASS_CLASS,
    FILE_LINK_INFORMATION_CLASS, FILE_LINK_INFORMATION_EX_BYPASS_CLASS,
    FILE_LINK_INFORMATION_EX_CLASS, FILE_OPEN, FILE_OVERWRITE, FILE_OVERWRITE_IF,
    FILE_RENAME_INFORMATION_BYPASS_CLASS, FILE_RENAME_INFORMATION_CLASS,
    FILE_RENAME_INFORMATION_EX_BYPASS_CLASS, FILE_RENAME_INFORMATION_EX_CLASS, FILE_SUPERSEDE,
    FLT_FILE_NAME_NORMALIZED, FLT_FILE_NAME_OPENED, FLT_FILE_NAME_QUERY_DEFAULT,
    FLT_PREOP_COMPLETE, FLT_PREOP_SUCCESS_NO_CALLBACK, FileRenameInformationHeader,
    FltCallbackData, FltFileNameInformation, FltGetDestinationFileNameInformation,
    FltGetFileNameInformation, FltRelatedObjects, FltReleaseFileNameInformation,
    FltSetCallbackDataDirty, FltSetFileInformationParams, IO_REPARSE, IoReplaceFileObjectName,
    PsGetCurrentProcessId, STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_REPARSE,
    STATUS_SUCCESS, WRITE_ACCESS_MASK,
};
use super::state::BOX_TABLE;

const HID_DEVICE_PREFIX_UPPER: [u16; 3] = [b'H' as u16, b'I' as u16, b'D' as u16];
const SL_OPEN_TARGET_DIRECTORY: u8 = 0x04;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_READ_DATA_ACCESS: u32 = 0x0000_0001;
const NON_DELETE_WRITE_MASK: u32 = WRITE_ACCESS_MASK & !DELETE_ACCESS;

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
    // `IopOpenLinkOrRenameTarget` issues `SL_OPEN_TARGET_DIRECTORY` from KernelMode
    // on behalf of user-mode `FileRenameInformation`/`FileLinkInformation`. Intercept
    // that case so `ParentOfTarget` reparses into Delta; skip all other kernel I/O.
    let is_target_dir_open = !cb.iopb.is_null()
        && (unsafe { (*cb.iopb).operation_flags } & SL_OPEN_TARGET_DIRECTORY) != 0;
    if cb.requestor_mode == 0 && !is_target_dir_open {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Fast-path exit for non-sandboxed host processes (~20ns shared spinlock).
    // SAFETY: Callable at PASSIVE_LEVEL.
    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some((box_id, box_root_upper)) = BOX_TABLE.box_context_for_pid(pid) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    let Some(canonical) = (if is_target_dir_open {
        query_opened_canonical_path(data)
    } else {
        query_canonical_path(data)
    }) else {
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

    // Delta root anti-loop and cross-box isolation check.
    match classify_delta_path(&canonical, &box_root_upper) {
        DeltaPathMatch::OwnBoxDelta { .. } => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        DeltaPathMatch::OtherBoxDelta => {
            BOX_TABLE.record_denied_open(pid);
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        DeltaPathMatch::NotInDelta => {}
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
        MountMode::ReadOnly => {
            if is_write_intent(cb) {
                BOX_TABLE.record_denied_open(pid);
                cb.io_status.status = STATUS_ACCESS_DENIED;
                cb.io_status.information = 0;
                FLT_PREOP_COMPLETE
            } else {
                FLT_PREOP_SUCCESS_NO_CALLBACK
            }
        }
        MountMode::OverlayCoW => handle_overlay_cow_create(
            data,
            cb,
            pid,
            &box_root_upper,
            &canonical,
            is_target_dir_open,
        ),
        MountMode::DirectRw => FLT_PREOP_SUCCESS_NO_CALLBACK,
    }
}

/// `IRP_MJ_SET_INFORMATION` pre-operation callback enforcing metadata-only
/// deletes (tombstones), cross-mount rename blocking, and hardlink prevention.
///
/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` with valid `data` and `flt_objects`.
pub unsafe extern "system" fn on_pre_set_information(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    _completion_context: *mut *mut c_void,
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
    let Some((_box_id, box_root_upper)) = BOX_TABLE.box_context_for_pid(pid) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    // SAFETY: `cb.iopb` points to a valid `FLT_IO_PARAMETER_BLOCK` for `IRP_MJ_SET_INFORMATION`;
    // `create_params` shares the exact union offset of `SetFileInformation`.
    let set_params =
        unsafe { &*(&(*cb.iopb).create_params as *const _ as *const FltSetFileInformationParams) };
    let info_class = set_params.file_information_class;

    let Some(canonical) = query_canonical_path(data) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    // Resolve whether this handle points into the box's Delta layer or host Base.
    let (is_in_delta, base_canonical_path, base_upper) =
        match classify_delta_path(&canonical, &box_root_upper) {
            DeltaPathMatch::OwnBoxDelta {
                base_canonical: Some(base_u),
            } => {
                let Ok(parsed) = CanonicalNtPath::parse_utf16(&base_u) else {
                    return FLT_PREOP_SUCCESS_NO_CALLBACK;
                };
                (true, parsed, base_u)
            }
            DeltaPathMatch::OwnBoxDelta {
                base_canonical: None,
            } => return FLT_PREOP_SUCCESS_NO_CALLBACK,
            DeltaPathMatch::OtherBoxDelta => {
                BOX_TABLE.record_denied_open(pid);
                cb.io_status.status = STATUS_ACCESS_DENIED;
                cb.io_status.information = 0;
                return FLT_PREOP_COMPLETE;
            }
            DeltaPathMatch::NotInDelta => {
                let Some(u) = canonical_nt_utf16(&canonical) else {
                    return FLT_PREOP_SUCCESS_NO_CALLBACK;
                };
                (false, canonical, u)
            }
        };

    let Some(src_res) = BOX_TABLE.lookup_path_for_pid(pid, &base_canonical_path) else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    match info_class {
        // Block hardlink creation outside DirectRw mounts.
        FILE_LINK_INFORMATION_CLASS
        | FILE_LINK_INFORMATION_BYPASS_CLASS
        | FILE_LINK_INFORMATION_EX_CLASS
        | FILE_LINK_INFORMATION_EX_BYPASS_CLASS => {
            if src_res.mode != MountMode::DirectRw {
                BOX_TABLE.record_denied_open(pid);
                cb.io_status.status = STATUS_ACCESS_DENIED;
                cb.io_status.information = 0;
                return FLT_PREOP_COMPLETE;
            }
            FLT_PREOP_SUCCESS_NO_CALLBACK
        }

        // Delete disposition (`DeleteFileW` / `RemoveDirectoryW`).
        FILE_DISPOSITION_INFORMATION_CLASS | FILE_DISPOSITION_INFORMATION_EX_CLASS => {
            if !is_disposition_deleting(info_class, set_params) {
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            }
            match src_res.mode {
                MountMode::Deny | MountMode::ReadOnly => {
                    BOX_TABLE.record_denied_open(pid);
                    cb.io_status.status = STATUS_ACCESS_DENIED;
                    cb.io_status.information = 0;
                    FLT_PREOP_COMPLETE
                }
                MountMode::OverlayCoW => {
                    BOX_TABLE.mark_cow_tombstone(pid, base_upper);
                    if is_in_delta {
                        // Allow NTFS to remove the Delta copy while the tombstone keeps Base hidden.
                        FLT_PREOP_SUCCESS_NO_CALLBACK
                    } else {
                        // Metadata-only delete: host Base file stays completely untouched.
                        cb.io_status.status = STATUS_SUCCESS;
                        cb.io_status.information = 0;
                        FLT_PREOP_COMPLETE
                    }
                }
                MountMode::DirectRw => FLT_PREOP_SUCCESS_NO_CALLBACK,
            }
        }

        // Rename (`MoveFileExW` / `SetFileInformationByHandle(FileRenameInfo)`).
        FILE_RENAME_INFORMATION_CLASS
        | FILE_RENAME_INFORMATION_BYPASS_CLASS
        | FILE_RENAME_INFORMATION_EX_CLASS
        | FILE_RENAME_INFORMATION_EX_BYPASS_CLASS => handle_pre_rename(
            cb,
            flt_objects,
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

fn handle_overlay_cow_create(
    data: *mut FltCallbackData,
    cb: &mut FltCallbackData,
    pid: u32,
    box_root_upper: &[u16],
    canonical: &CanonicalNtPath,
    is_target_dir_open: bool,
) -> i32 {
    let Some(base_upper) = canonical_nt_utf16(canonical) else {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    };
    let Some(delta_path) = map_base_to_delta(box_root_upper, canonical) else {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    };

    // Rename target-directory open (`SL_OPEN_TARGET_DIRECTORY`): `FltGetFileNameInformation`
    // strips the rename target leaf and returns only the parent directory (`canonical`).
    // Ensure the Delta parent directory itself exists and reparse to `<delta_dir>\<leaf>`
    // so `NtfsOpenTargetDirectory` opens `<delta_dir>` as `ParentOfTarget`.
    if is_target_dir_open {
        let st = cow::ensure_delta_dir_tree(box_root_upper, canonical, &delta_path);
        if st < 0 {
            cb.io_status.status = st;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        let mut target_with_leaf = delta_path;
        let leaf = extract_file_object_leaf(cb);
        let suffix = if leaf.is_empty() {
            &[b'_' as u16][..]
        } else {
            leaf.as_slice()
        };
        if target_with_leaf.try_reserve(1 + suffix.len()).is_err() {
            cb.io_status.status = STATUS_ACCESS_DENIED;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        target_with_leaf.push(b'\\' as u16);
        target_with_leaf.extend_from_slice(suffix);
        return reparse_create(cb, &target_with_leaf);
    }
    let (is_promoted, is_base_hidden, _is_delete_stub) = BOX_TABLE
        .cow_state_for_pid(pid, &base_upper)
        .unwrap_or((false, false, false));

    let (disposition, create_options, desired_access) = create_intent_fields(cb);
    let delete_on_close = (create_options & FILE_DELETE_ON_CLOSE) != 0;

    // 1. Already promoted to Delta: reparse both reads and writes to Delta.
    if is_promoted {
        if delete_on_close {
            BOX_TABLE.mark_cow_tombstone(pid, base_upper);
        }
        return reparse_create(cb, &delta_path);
    }

    // 2. Delete-on-close targeting an unpromoted Base entry: record tombstone and
    //    strip `FILE_DELETE_ON_CLOSE` so closing the handle never deletes Base.
    if delete_on_close && disposition == FILE_OPEN {
        if is_base_hidden {
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        BOX_TABLE.mark_cow_tombstone(pid, base_upper);
        if !cb.iopb.is_null() {
            // SAFETY: `cb.iopb` is valid for `PreCreate`; marking dirty after stripping flag.
            unsafe {
                (*cb.iopb).create_params.options &= !FILE_DELETE_ON_CLOSE;
                FltSetCallbackDataDirty(data);
            }
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 3. Delete-only open (`DeleteFileW` / `MoveFileExW` opens with `DELETE` + `FILE_OPEN`
    //    before `SetInformation`): materialize a zero-byte Low-IL Delta stub so NTFS grants
    //    `DELETE` access without copying Base data or requiring host write privileges.
    if is_delete_only_open(disposition, create_options, desired_access) {
        if is_base_hidden {
            cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        match cow::prepare_delete_stub(box_root_upper, canonical, &base_upper, &delta_path) {
            Ok(()) => {
                BOX_TABLE.mark_cow_delete_stub(pid, base_upper);
                return reparse_create(cb, &delta_path);
            }
            Err(st) => {
                cb.io_status.status = st;
                cb.io_status.information = 0;
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    // 4. Write/create intent: promote Base -> Delta (or prepare ancestors for a new file)
    //    and reparse to Delta.
    if is_write_intent(cb) {
        let truncate_only = matches!(
            disposition,
            FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF
        );
        let want_dir = (create_options & FILE_DIRECTORY_FILE) != 0;
        match cow::promote_to_delta(
            box_root_upper,
            canonical,
            &base_upper,
            &delta_path,
            is_base_hidden,
            truncate_only,
            want_dir,
        ) {
            Ok(is_dir) => {
                BOX_TABLE.mark_cow_promoted(pid, base_upper, is_dir);
                return reparse_create(cb, &delta_path);
            }
            Err(st) => {
                cb.io_status.status = st;
                cb.io_status.information = 0;
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    // 5. Read-only open on an unpromoted Base path: hide if tombstoned, else zero-copy passthrough.
    if is_base_hidden {
        cb.io_status.status = STATUS_OBJECT_NAME_NOT_FOUND;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

#[allow(clippy::too_many_arguments)]
fn handle_pre_rename(
    cb: &mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    set_params: &FltSetFileInformationParams,
    pid: u32,
    box_root_upper: &[u16],
    src_mode: MountMode,
    is_in_delta: bool,
    src_base_path: &CanonicalNtPath,
    src_base_upper: Vec<u16>,
) -> i32 {
    if src_mode == MountMode::Deny || src_mode == MountMode::ReadOnly {
        BOX_TABLE.record_denied_open(pid);
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }

    let Some(dst_canonical) = query_rename_destination(cb, flt_objects, set_params) else {
        // Fail closed when destination path cannot be resolved.
        BOX_TABLE.record_denied_open(pid);
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    };

    // Unwrap destination if it was resolved relative to an OwnBoxDelta handle.
    let dst_base_path = match classify_delta_path(&dst_canonical, box_root_upper) {
        DeltaPathMatch::OwnBoxDelta {
            base_canonical: Some(base_u),
        } => match CanonicalNtPath::parse_utf16(&base_u) {
            Ok(p) => p,
            Err(_) => {
                cb.io_status.status = STATUS_ACCESS_DENIED;
                cb.io_status.information = 0;
                return FLT_PREOP_COMPLETE;
            }
        },
        DeltaPathMatch::OtherBoxDelta
        | DeltaPathMatch::OwnBoxDelta {
            base_canonical: None,
        } => {
            BOX_TABLE.record_denied_open(pid);
            cb.io_status.status = STATUS_ACCESS_DENIED;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        }
        DeltaPathMatch::NotInDelta => dst_canonical,
    };

    let Some(dst_res) = BOX_TABLE.lookup_path_for_pid(pid, &dst_base_path) else {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    };

    // Block cross-mount renames and renames into Deny/ReadOnly.
    if dst_res.mode != src_mode {
        BOX_TABLE.record_denied_open(pid);
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if src_mode == MountMode::DirectRw {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Intra-OverlayCoW rename: `src` is already a Delta file (either promoted or
    // a zero-byte delete stub), and `ParentOfTarget` was already reparsed into
    // Delta by `PreCreate`. Populate the stub with real Base bytes if needed,
    // rewrite `FILE_RENAME_INFORMATION.FileName` to the leaf name so NTFS moves
    // cleanly inside `ParentOfTarget`, update overlay metadata, and let NTFS
    // complete the Delta rename natively (Filter Verifier compliant).
    if !is_in_delta {
        BOX_TABLE.record_denied_open(pid);
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    }

    let (_src_promoted, _src_hidden, src_is_stub) = BOX_TABLE
        .cow_state_for_pid(pid, &src_base_upper)
        .unwrap_or((false, false, false));
    let Some(dst_base_upper) = canonical_nt_utf16(&dst_base_path) else {
        cb.io_status.status = STATUS_ACCESS_DENIED;
        cb.io_status.information = 0;
        return FLT_PREOP_COMPLETE;
    };

    let mut is_dir = false;
    if src_is_stub {
        let Some(src_delta) = map_base_to_delta(box_root_upper, src_base_path) else {
            cb.io_status.status = STATUS_ACCESS_DENIED;
            cb.io_status.information = 0;
            return FLT_PREOP_COMPLETE;
        };
        match cow::populate_delta_stub(&src_base_upper, &src_delta) {
            Ok(dir) => is_dir = dir,
            Err(st) => {
                cb.io_status.status = st;
                cb.io_status.information = 0;
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    // Rewrite `FileName` in-place to the final leaf component (always <= original full path).
    if let Some(leaf) = dst_base_path.relative_segments().last() {
        let name_offset = offset_of!(FileRenameInformationHeader, file_name);
        let leaf_bytes = leaf.len() * 2;
        if !set_params.info_buffer.is_null()
            && name_offset + leaf_bytes <= set_params.length as usize
        {
            // SAFETY: `info_buffer` is writable kernel buffer allocated by I/O Manager
            // for `set_params.length` bytes, and `leaf_bytes <= original FileNameLength`.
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
        }
    }

    BOX_TABLE.mark_cow_promoted(pid, dst_base_upper, is_dir);
    BOX_TABLE.mark_cow_tombstone(pid, src_base_upper);
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

/// Extracts the final path component from `TargetFileObject->FileName` (offset `0x58`).
fn extract_file_object_leaf(cb: &FltCallbackData) -> Vec<u16> {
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

fn query_opened_canonical_path(data: *mut FltCallbackData) -> Option<CanonicalNtPath> {
    let mut name_info: *mut FltFileNameInformation = null_mut();
    // On `SL_OPEN_TARGET_DIRECTORY`, `FLT_FILE_NAME_NORMALIZED` strips the leaf
    // rename target name and returns only the parent directory; `FLT_FILE_NAME_OPENED`
    // preserves the leaf component required for `STATUS_REPARSE`.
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
    let parsed = {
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
    parsed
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

    let parsed = {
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
    parsed
}

fn query_rename_destination(
    cb: &FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    set_params: &FltSetFileInformationParams,
) -> Option<CanonicalNtPath> {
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
    let parsed = {
        // SAFETY: `dst_info` is valid until `FltReleaseFileNameInformation`.
        let name_us = unsafe { (*dst_info).name };
        let units_len = (name_us.length / 2) as usize;
        if name_us.buffer.is_null() || units_len == 0 {
            None
        } else {
            // SAFETY: `name_us.buffer` points to `units_len` UTF-16 code units.
            let slice = unsafe { &*slice_from_raw_parts(name_us.buffer, units_len) };
            CanonicalNtPath::parse_utf16(slice).ok()
        }
    };
    // SAFETY: Releases `dst_info` acquired above.
    unsafe { FltReleaseFileNameInformation(dst_info) };
    parsed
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
    canonical_nt_utf16(canonical).unwrap_or_default()
}

fn create_intent_fields(cb: &FltCallbackData) -> (u32, u32, u32) {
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

fn is_delete_only_open(disposition: u32, create_options: u32, desired_access: u32) -> bool {
    disposition == FILE_OPEN
        && (create_options & FILE_DELETE_ON_CLOSE) == 0
        && (desired_access & DELETE_ACCESS) != 0
        && (desired_access & (NON_DELETE_WRITE_MASK | FILE_READ_DATA_ACCESS)) == 0
}

fn is_write_intent(cb: &FltCallbackData) -> bool {
    let (disposition, create_options, desired_access) = create_intent_fields(cb);
    matches!(
        disposition,
        FILE_SUPERSEDE | FILE_CREATE | FILE_OVERWRITE | FILE_OVERWRITE_IF
    ) || (create_options & FILE_DELETE_ON_CLOSE) != 0
        || (desired_access & WRITE_ACCESS_MASK) != 0
}

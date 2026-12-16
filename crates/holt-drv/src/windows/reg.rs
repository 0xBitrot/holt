//! Ring 0 registry virtualization via `CmRegisterCallbackEx` and
//! `STATUS_CALLBACK_BYPASS` backed by per-box private hives mounted at
//! `\REGISTRY\A\HOLT_<box_hex>`.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut, slice_from_raw_parts};
use core::sync::atomic::{AtomicI64, Ordering};

use holt_vfs_core::{
    REG_KEY_READ, RegDecision, RegOverlayMatch, box_reg_root_upper, classify_reg_overlay,
    classify_registry_path, map_reg_to_overlay, normalize_reg_granted_access, normalize_reg_path,
    reg_ancestor_keys, try_fold_utf16,
};

use super::ffi::{
    CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
    CmUnRegisterCallback, ExGetPreviousMode, KERNEL_MODE, KEY_ALL_ACCESS, KEY_EXPLICIT_WRITE_MASK,
    KEY_SET_HANDLE_TAGS_INFORMATION, MAXIMUM_ALLOWED, NtStatus, ObReferenceObjectByHandle,
    PsGetCurrentProcessId, REG_NT_CALLBACK_OBJECT_CONTEXT_CLEANUP, REG_NT_POST_DELETE_KEY,
    REG_NT_POST_DELETE_VALUE_KEY, REG_NT_POST_RENAME_KEY, REG_NT_POST_SET_VALUE_KEY,
    REG_NT_PRE_CREATE_KEY_EX, REG_NT_PRE_DELETE_KEY, REG_NT_PRE_DELETE_VALUE_KEY,
    REG_NT_PRE_ENUMERATE_KEY, REG_NT_PRE_ENUMERATE_VALUE_KEY, REG_NT_PRE_OPEN_KEY_EX,
    REG_NT_PRE_QUERY_KEY, REG_NT_PRE_QUERY_VALUE_KEY, REG_NT_PRE_RENAME_KEY,
    REG_NT_PRE_SET_INFORMATION_KEY, REG_NT_PRE_SET_VALUE_KEY, RegCallbackContextCleanupInformation,
    RegCreateKeyInformationV1, RegDeleteKeyInformation, RegDeleteValueKeyInformation,
    RegEnumerateKeyInformation, RegEnumerateValueKeyInformation, RegPostOperationInformation,
    RegQueryKeyInformation, RegQueryValueKeyInformation, RegRenameKeyInformation,
    RegSetInformationKeyInformation, RegSetValueKeyInformation, STATUS_ACCESS_DENIED,
    STATUS_CALLBACK_BYPASS, STATUS_INSUFFICIENT_RESOURCES, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SUCCESS, UnicodeString, ZwClose, ZwCreateKey, ZwOpenKey,
    with_nt_rel_object_attributes,
};
use super::reg_enum::{
    RegKeyCache, handle_enumerate_key, handle_enumerate_value_key, handle_query_key,
    handle_query_value_key, key_has_value,
};
use super::state::{BOX_TABLE, PoolArc, reclaim_raw, try_box_raw, try_clone_u16};

// Altitude `"135420"` in UTF-16 matching our minifilter altitude.
static REG_ALTITUDE: [u16; 6] = [
    b'1' as u16,
    b'3' as u16,
    b'5' as u16,
    b'4' as u16,
    b'2' as u16,
    b'0' as u16,
];

pub(super) const REG_A_PREFIX_UPPER: &[u8] = b"\\REGISTRY\\A";
const REG_CREATED_NEW_KEY: u32 = 1;
const REG_OPENED_EXISTING_KEY: u32 = 2;

static REG_COOKIE: AtomicI64 = AtomicI64::new(0);

pub(super) struct KernelKeyHandle(pub(super) *mut c_void);

impl Drop for KernelKeyHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` at PASSIVE_LEVEL.
            unsafe { ZwClose(self.0) };
        }
    }
}

pub(super) fn current_reg_cookie() -> Result<i64, NtStatus> {
    let cookie = REG_COOKIE.load(Ordering::Acquire);
    if cookie == 0 {
        Err(STATUS_ACCESS_DENIED)
    } else {
        Ok(cookie)
    }
}

pub fn register(driver_object: *mut c_void, out_cookie: &mut i64) -> NtStatus {
    let altitude = UnicodeString::from_static(&REG_ALTITUDE);
    let mut cookie: i64 = 0;
    // SAFETY: Running at PASSIVE_LEVEL during `DriverEntry` with valid `DRIVER_OBJECT`.
    let st = unsafe {
        CmRegisterCallbackEx(
            on_reg_callback,
            &altitude,
            driver_object,
            null_mut(),
            &mut cookie,
            null_mut(),
        )
    };
    if st >= 0 {
        *out_cookie = cookie;
        REG_COOKIE.store(cookie, Ordering::Release);
    }
    st
}

pub fn unregister(cookie: i64) {
    if cookie != 0 {
        REG_COOKIE.store(0, Ordering::Release);
        // SAFETY: PASSIVE_LEVEL teardown with exact cookie from `CmRegisterCallbackEx`.
        unsafe { CmUnRegisterCallback(cookie) };
    }
}

struct PendingRegDelete {
    box_id: [u8; 16],
    logical: Vec<u16>,
}

struct PendingRegValueOp {
    box_id: [u8; 16],
    logical: Vec<u16>,
    val_upper: Vec<u16>,
}

struct PendingRegRename {
    box_id: [u8; 16],
    src_logical: Vec<u16>,
    dst_logical: Vec<u16>,
}

/// Registry notification callback invoked by Configuration Manager (`Cm`).
///
/// # Safety
/// Invoked by `ntoskrnl` at `PASSIVE_LEVEL` with `arg1` encoding `REG_NOTIFY_CLASS`
/// and `arg2` pointing to the corresponding notification struct.
unsafe extern "system" fn on_reg_callback(
    _callback_context: *mut c_void,
    arg1: *mut c_void,
    arg2: *mut c_void,
) -> NtStatus {
    if arg2.is_null() {
        return STATUS_SUCCESS;
    }

    let notify = arg1 as usize;
    if notify == REG_NT_CALLBACK_OBJECT_CONTEXT_CLEANUP {
        // SAFETY: `arg2` is `PREG_CALLBACK_CONTEXT_CLEANUP_INFORMATION`.
        let info = unsafe { &*arg2.cast::<RegCallbackContextCleanupInformation>() };
        if !info.object_context.is_null() {
            // SAFETY: `object_context` holds one `PoolArc<RegKeyCache>` ref from `into_raw`.
            drop(unsafe { PoolArc::<RegKeyCache>::from_raw(info.object_context) });
        }
        return STATUS_SUCCESS;
    }
    if notify == REG_NT_POST_DELETE_KEY {
        // SAFETY: `arg2` is `PREG_POST_OPERATION_INFORMATION` for `RegNtPostDeleteKey`.
        let info = unsafe { &mut *arg2.cast::<RegPostOperationInformation>() };
        return handle_post_delete_key(info);
    }
    if notify == REG_NT_POST_SET_VALUE_KEY {
        // SAFETY: `arg2` is `PREG_POST_OPERATION_INFORMATION` for `RegNtPostSetValueKey`.
        let info = unsafe { &mut *arg2.cast::<RegPostOperationInformation>() };
        return handle_post_set_value_key(info);
    }
    if notify == REG_NT_POST_DELETE_VALUE_KEY {
        // SAFETY: `arg2` is `PREG_POST_OPERATION_INFORMATION` for `RegNtPostDeleteValueKey`.
        let info = unsafe { &mut *arg2.cast::<RegPostOperationInformation>() };
        return handle_post_delete_value_key(info);
    }
    if notify == REG_NT_POST_RENAME_KEY {
        // SAFETY: `arg2` is `PREG_POST_OPERATION_INFORMATION` for `RegNtPostRenameKey`.
        let info = unsafe { &mut *arg2.cast::<RegPostOperationInformation>() };
        return handle_post_rename_key(info);
    }

    // Never intercept kernel-mode registry operations (including our own `Zw*` calls).
    // SAFETY: Callable at PASSIVE_LEVEL.
    if unsafe { ExGetPreviousMode() } == KERNEL_MODE {
        return STATUS_SUCCESS;
    }

    if !matches!(
        notify,
        REG_NT_PRE_CREATE_KEY_EX
            | REG_NT_PRE_OPEN_KEY_EX
            | REG_NT_PRE_DELETE_KEY
            | REG_NT_PRE_SET_VALUE_KEY
            | REG_NT_PRE_DELETE_VALUE_KEY
            | REG_NT_PRE_SET_INFORMATION_KEY
            | REG_NT_PRE_RENAME_KEY
            | REG_NT_PRE_ENUMERATE_KEY
            | REG_NT_PRE_ENUMERATE_VALUE_KEY
            | REG_NT_PRE_QUERY_KEY
            | REG_NT_PRE_QUERY_VALUE_KEY
    ) {
        return STATUS_SUCCESS;
    }

    // Fast-path exit for non-sandboxed host processes.
    // SAFETY: Callable at PASSIVE_LEVEL.
    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some(box_id) = BOX_TABLE.box_id_for_pid(pid) else {
        return STATUS_SUCCESS;
    };

    match notify {
        REG_NT_PRE_CREATE_KEY_EX => {
            // SAFETY: `arg2` is `PREG_CREATE_KEY_INFORMATION_V1`.
            let info = unsafe { &mut *arg2.cast::<RegCreateKeyInformationV1>() };
            handle_create_or_open(pid, &box_id, info, true)
        }
        REG_NT_PRE_OPEN_KEY_EX => {
            // SAFETY: `arg2` is `PREG_OPEN_KEY_INFORMATION_V1`.
            let info = unsafe { &mut *arg2.cast::<RegCreateKeyInformationV1>() };
            handle_create_or_open(pid, &box_id, info, false)
        }
        REG_NT_PRE_DELETE_KEY => {
            // SAFETY: `arg2` is `PREG_DELETE_KEY_INFORMATION`.
            let info = unsafe { &mut *arg2.cast::<RegDeleteKeyInformation>() };
            handle_pre_delete_key(pid, &box_id, info)
        }
        REG_NT_PRE_SET_VALUE_KEY => {
            // SAFETY: `arg2` is `PREG_SET_VALUE_KEY_INFORMATION`.
            let info = unsafe { &mut *arg2.cast::<RegSetValueKeyInformation>() };
            handle_pre_set_value_key(pid, &box_id, info)
        }
        REG_NT_PRE_DELETE_VALUE_KEY => {
            // SAFETY: `arg2` is `PREG_DELETE_VALUE_KEY_INFORMATION`.
            let info = unsafe { &mut *arg2.cast::<RegDeleteValueKeyInformation>() };
            handle_pre_delete_value_key(pid, &box_id, info)
        }
        REG_NT_PRE_SET_INFORMATION_KEY => {
            // SAFETY: `arg2` is `PREG_SET_INFORMATION_KEY_INFORMATION`.
            let info = unsafe { &*arg2.cast::<RegSetInformationKeyInformation>() };
            handle_pre_set_information_key(pid, &box_id, info)
        }
        REG_NT_PRE_RENAME_KEY => {
            // SAFETY: `arg2` is `PREG_RENAME_KEY_INFORMATION`.
            let info = unsafe { &mut *arg2.cast::<RegRenameKeyInformation>() };
            handle_pre_rename_key(pid, &box_id, info)
        }
        REG_NT_PRE_ENUMERATE_KEY => {
            // SAFETY: `arg2` is `PREG_ENUMERATE_KEY_INFORMATION`.
            let info = unsafe { &mut *arg2.cast::<RegEnumerateKeyInformation>() };
            handle_enumerate_key(pid, &box_id, info)
        }
        REG_NT_PRE_ENUMERATE_VALUE_KEY => {
            // SAFETY: `arg2` is `PREG_ENUMERATE_VALUE_KEY_INFORMATION`.
            let info = unsafe { &mut *arg2.cast::<RegEnumerateValueKeyInformation>() };
            handle_enumerate_value_key(pid, &box_id, info)
        }
        REG_NT_PRE_QUERY_KEY => {
            // SAFETY: `arg2` is `PREG_QUERY_KEY_INFORMATION`.
            let info = unsafe { &mut *arg2.cast::<RegQueryKeyInformation>() };
            handle_query_key(pid, &box_id, info)
        }
        REG_NT_PRE_QUERY_VALUE_KEY => {
            // SAFETY: `arg2` is `PREG_QUERY_VALUE_KEY_INFORMATION`.
            let info = unsafe { &*arg2.cast::<RegQueryValueKeyInformation>() };
            handle_query_value_key(pid, &box_id, info)
        }
        _ => STATUS_SUCCESS,
    }
}

pub(super) fn is_reg_a_path(upper: &[u16]) -> bool {
    upper.len() >= REG_A_PREFIX_UPPER.len()
        && upper[..REG_A_PREFIX_UPPER.len()]
            .iter()
            .zip(REG_A_PREFIX_UPPER.iter())
            .all(|(&cu, &b)| cu == b as u16)
        && (upper.len() == REG_A_PREFIX_UPPER.len()
            || upper[REG_A_PREFIX_UPPER.len()] == b'\\' as u16)
}

fn handle_create_or_open(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegCreateKeyInformationV1,
    is_create: bool,
) -> NtStatus {
    let root_name = match query_key_object_name(info.root_object) {
        Ok(v) => v,
        Err(st) => {
            BOX_TABLE.record_denied_open(pid);
            return st;
        }
    };
    let rel_name = match read_unicode_string(info.complete_name) {
        Ok(v) => v,
        Err(st) => {
            BOX_TABLE.record_denied_open(pid);
            return st;
        }
    };
    let Some(full_upper) = normalize_reg_path(root_name.as_deref(), rel_name.as_deref()) else {
        BOX_TABLE.record_denied_open(pid);
        return STATUS_ACCESS_DENIED;
    };

    let explicit_write = is_create || (info.desired_access & KEY_EXPLICIT_WRITE_MASK) != 0;
    let has_max_allowed = (info.desired_access & MAXIMUM_ALLOWED) != 0;

    // Resolve relative paths under already-redirected overlay handles back to
    // their logical host key so policy checks and host read-fallback still apply.
    let (logical_upper, from_overlay) = match classify_reg_overlay(&full_upper, box_id) {
        RegOverlayMatch::HostKey => {
            // Protect private `\REGISTRY\A` namespace root and foreign app hives.
            if is_reg_a_path(&full_upper) {
                if explicit_write {
                    BOX_TABLE.record_denied_open(pid);
                    return STATUS_ACCESS_DENIED;
                }
                if full_upper.len() > REG_A_PREFIX_UPPER.len() {
                    BOX_TABLE.record_denied_open(pid);
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
            }
            (full_upper, false)
        }
        RegOverlayMatch::OwnBoxOverlay {
            logical_key: Some(logical),
        } => (logical, true),
        RegOverlayMatch::OwnBoxOverlay { logical_key: None } => {
            return if explicit_write {
                STATUS_ACCESS_DENIED
            } else if has_max_allowed {
                redirect_readonly(Some(box_id), info, &full_upper)
            } else {
                STATUS_SUCCESS
            };
        }
        RegOverlayMatch::OtherBoxOverlay => {
            BOX_TABLE.record_denied_open(pid);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    };

    match classify_registry_path(&logical_upper) {
        RegDecision::DenyHostSecret => {
            BOX_TABLE.record_denied_open(pid);
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        RegDecision::ReadOnlySystem => {
            if explicit_write {
                BOX_TABLE.record_denied_open(pid);
                STATUS_ACCESS_DENIED
            } else if from_overlay || has_max_allowed {
                redirect_readonly(None, info, &logical_upper)
            } else {
                STATUS_SUCCESS
            }
        }
        RegDecision::OverlayCoW => {
            let is_write = explicit_write || has_max_allowed;
            let (is_promoted, is_base_hidden) = BOX_TABLE.reg_state_for_pid(pid, &logical_upper);
            if !is_create && !is_write && !is_promoted {
                if is_base_hidden {
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
                if from_overlay {
                    let st = redirect_readonly(None, info, &logical_upper);
                    return if st == STATUS_OBJECT_NAME_NOT_FOUND {
                        STATUS_SUCCESS
                    } else {
                        st
                    };
                }
                return STATUS_SUCCESS;
            }
            if !is_create && !is_promoted && is_base_hidden {
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
            redirect_to_overlay(
                pid,
                box_id,
                info,
                &logical_upper,
                is_create,
                is_write && !is_promoted,
                is_base_hidden,
            )
        }
    }
}

fn redirect_readonly(
    box_id: Option<&[u8; 16]>,
    info: &mut RegCreateKeyInformationV1,
    key_path: &[u16],
) -> NtStatus {
    if info.result_object.is_null() {
        return STATUS_ACCESS_DENIED;
    }
    let handle = match open_key_by_scope(box_id, key_path, REG_KEY_READ) {
        Ok(h) => h,
        Err(st) => return st,
    };
    complete_bypass_with_handle(info, handle, REG_OPENED_EXISTING_KEY, true)
}

fn redirect_to_overlay(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegCreateKeyInformationV1,
    full_upper: &[u16],
    is_create: bool,
    promote_if_host_exists: bool,
    is_base_hidden: bool,
) -> NtStatus {
    if info.result_object.is_null() {
        return STATUS_ACCESS_DENIED;
    }
    let Some(overlay_key) = map_reg_to_overlay(box_id, full_upper) else {
        return STATUS_ACCESS_DENIED;
    };

    if !is_create {
        let mut disp: u32 = REG_OPENED_EXISTING_KEY;
        match open_or_create_overlay_key(box_id, &overlay_key, false, KEY_ALL_ACCESS, &mut disp) {
            Ok(handle) => return complete_bypass_with_handle(info, handle, disp, false),
            Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND)
                if promote_if_host_exists =>
            {
                // Never materialize a missing key on `NtOpenKey*`: promote into
                // the overlay only when the Base key exists on the host.
                if let Err(st) = open_key_by_scope(None, full_upper, REG_KEY_READ) {
                    return st;
                }
            }
            Err(st) => return st,
        }
    }

    let Some(ancestors) = reg_ancestor_keys(box_id, &overlay_key) else {
        return STATUS_ACCESS_DENIED;
    };
    for anc in &ancestors {
        if ensure_overlay_key(box_id, anc).is_err() {
            return STATUS_ACCESS_DENIED;
        }
    }

    let Some(promoted_key) = try_clone_u16(full_upper) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };

    let mut disp: u32 = REG_OPENED_EXISTING_KEY;
    let handle =
        match open_or_create_overlay_key(box_id, &overlay_key, true, KEY_ALL_ACCESS, &mut disp) {
            Ok(h) => h,
            Err(st) => return st,
        };

    // The overlay copy is new, but the sandbox already saw the key if it
    // exists on the host and is not tombstoned: report it as opened so apps
    // don't re-run first-time initialization over existing settings.
    let out_disp = if is_create
        && disp == REG_CREATED_NEW_KEY
        && !is_base_hidden
        && host_key_exists(full_upper)
    {
        REG_OPENED_EXISTING_KEY
    } else if is_create {
        disp
    } else {
        REG_OPENED_EXISTING_KEY
    };
    let status = complete_bypass_with_handle(info, handle, out_disp, false);
    if status == STATUS_CALLBACK_BYPASS {
        BOX_TABLE.mark_reg_promoted(pid, promoted_key);
    }
    status
}

/// Whether `nt_key` exists on the host. Anything but "not found" counts as
/// existing, so an unreadable host key is never reported as newly created.
fn host_key_exists(nt_key: &[u16]) -> bool {
    !matches!(
        open_key_by_scope(None, nt_key, REG_KEY_READ),
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND)
    )
}

fn complete_bypass_with_handle(
    info: &mut RegCreateKeyInformationV1,
    handle: KernelKeyHandle,
    disp: u32,
    read_only: bool,
) -> NtStatus {
    let mut key_obj: *mut c_void = null_mut();
    // SAFETY: Converts valid kernel registry handle into a referenced `CM_KEY_BODY`
    // pointer; ownership transfers to Configuration Manager via `ResultObject`.
    let ref_st = unsafe {
        ObReferenceObjectByHandle(handle.0, 0, info.object_type, 0, &mut key_obj, null_mut())
    };
    drop(handle);
    if ref_st < 0 || key_obj.is_null() {
        return if ref_st < 0 {
            ref_st
        } else {
            STATUS_ACCESS_DENIED
        };
    }

    // SAFETY: `info.result_object` was checked non-null by caller; `disposition` is optional.
    unsafe {
        *info.result_object = key_obj;
        if !info.disposition.is_null() {
            *info.disposition = disp;
        }
    }
    info.granted_access = normalize_reg_granted_access(info.desired_access, read_only);
    STATUS_CALLBACK_BYPASS
}

pub(super) fn resolve_object_reg_path(key_obj: *mut c_void) -> Result<Vec<u16>, NtStatus> {
    let Some(raw_name) = query_key_object_name(key_obj)? else {
        return Err(STATUS_ACCESS_DENIED);
    };
    normalize_reg_path(None, Some(&raw_name)).ok_or(STATUS_ACCESS_DENIED)
}

fn resolve_own_cow_overlay(
    pid: u32,
    box_id: &[u8; 16],
    key_obj: *mut c_void,
) -> Result<(Vec<u16>, Vec<u16>), NtStatus> {
    let Ok(full_upper) = resolve_object_reg_path(key_obj) else {
        BOX_TABLE.record_denied_open(pid);
        return Err(STATUS_ACCESS_DENIED);
    };
    let RegOverlayMatch::OwnBoxOverlay {
        logical_key: Some(logical),
    } = classify_reg_overlay(&full_upper, box_id)
    else {
        BOX_TABLE.record_denied_open(pid);
        return Err(STATUS_ACCESS_DENIED);
    };
    if classify_registry_path(&logical) != RegDecision::OverlayCoW {
        BOX_TABLE.record_denied_open(pid);
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok((logical, full_upper))
}

fn handle_pre_delete_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegDeleteKeyInformation,
) -> NtStatus {
    let Ok((logical, _)) = resolve_own_cow_overlay(pid, box_id, info.object) else {
        return STATUS_ACCESS_DENIED;
    };
    let Ok(ctx_ptr) = try_box_raw(PendingRegDelete {
        box_id: *box_id,
        logical,
    }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    info.call_context = ctx_ptr;
    STATUS_SUCCESS
}

fn handle_post_delete_key(info: &mut RegPostOperationInformation) -> NtStatus {
    if info.call_context.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `call_context` was populated once by `handle_pre_delete_key` via `try_box_raw`.
    let pending = unsafe { reclaim_raw::<PendingRegDelete>(info.call_context) };
    info.call_context = null_mut();
    if info.status >= 0 {
        BOX_TABLE.mark_reg_tombstone_in_box(pending.box_id, pending.logical);
    }
    STATUS_SUCCESS
}

fn handle_pre_set_value_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegSetValueKeyInformation,
) -> NtStatus {
    let Ok((logical, _)) = resolve_own_cow_overlay(pid, box_id, info.object) else {
        return STATUS_ACCESS_DENIED;
    };
    let val_raw = match read_unicode_string(info.value_name) {
        Ok(Some(v)) => v,
        Ok(None) => Vec::new(),
        Err(st) => return st,
    };
    let Some(val_upper) = try_fold_utf16(&val_raw) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(ctx_ptr) = try_box_raw(PendingRegValueOp {
        box_id: *box_id,
        logical,
        val_upper,
    }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    info.call_context = ctx_ptr;
    STATUS_SUCCESS
}

fn handle_post_set_value_key(info: &mut RegPostOperationInformation) -> NtStatus {
    if info.call_context.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `call_context` was populated once by `handle_pre_set_value_key`.
    let pending = unsafe { reclaim_raw::<PendingRegValueOp>(info.call_context) };
    info.call_context = null_mut();
    if info.status >= 0 {
        BOX_TABLE.clear_reg_value_tombstone_in_box(
            pending.box_id,
            &pending.logical,
            &pending.val_upper,
        );
    }
    STATUS_SUCCESS
}

fn handle_pre_delete_value_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegDeleteValueKeyInformation,
) -> NtStatus {
    let Ok((logical, full_upper)) = resolve_own_cow_overlay(pid, box_id, info.object) else {
        return STATUS_ACCESS_DENIED;
    };
    let val_raw = match read_unicode_string(info.value_name) {
        Ok(Some(v)) => v,
        Ok(None) => Vec::new(),
        Err(st) => return st,
    };
    let Some(val_upper) = try_fold_utf16(&val_raw) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };

    if key_has_value(Some(box_id), &full_upper, info.value_name) {
        let Ok(ctx_ptr) = try_box_raw(PendingRegValueOp {
            box_id: *box_id,
            logical,
            val_upper,
        }) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        info.call_context = ctx_ptr;
        return STATUS_SUCCESS;
    }

    let (_, _, is_val_tombstoned) = BOX_TABLE.reg_query_context_for_pid(pid, &logical, &val_upper);
    if is_val_tombstoned {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    // A value that lives only in Host must be tombstoned via `STATUS_CALLBACK_BYPASS`
    // because Overlay keys do not hold unmodified Host values.
    if key_has_value(None, &logical, info.value_name) {
        BOX_TABLE.mark_reg_value_tombstone_in_box(*box_id, logical, val_upper);
        return STATUS_CALLBACK_BYPASS;
    }
    STATUS_OBJECT_NAME_NOT_FOUND
}

fn handle_post_delete_value_key(info: &mut RegPostOperationInformation) -> NtStatus {
    if info.call_context.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `call_context` was populated once by `handle_pre_delete_value_key`.
    let pending = unsafe { reclaim_raw::<PendingRegValueOp>(info.call_context) };
    info.call_context = null_mut();
    if info.status >= 0 {
        BOX_TABLE.mark_reg_value_tombstone_in_box(
            pending.box_id,
            pending.logical,
            pending.val_upper,
        );
    }
    STATUS_SUCCESS
}

fn handle_pre_set_information_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &RegSetInformationKeyInformation,
) -> NtStatus {
    // `KeySetHandleTagsInformation` stores a 16-bit per-handle tag on the
    // caller's own handle (used by `wow64.dll` and `RegOpenKeyExW` with
    // `KEY_WOW64_64KEY` / `KEY_WOW64_32KEY`) without mutating any hive. Allow
    // it on any non-secret key the box may open; keep all hive-mutating classes
    // restricted to the box's own `OverlayCoW` hive.
    if info.key_set_information_class == KEY_SET_HANDLE_TAGS_INFORMATION {
        let Ok(full_upper) = resolve_object_reg_path(info.object) else {
            BOX_TABLE.record_denied_open(pid);
            return STATUS_ACCESS_DENIED;
        };
        let logical_upper = match classify_reg_overlay(&full_upper, box_id) {
            RegOverlayMatch::HostKey => {
                if is_reg_a_path(&full_upper) && full_upper.len() > REG_A_PREFIX_UPPER.len() {
                    BOX_TABLE.record_denied_open(pid);
                    return STATUS_ACCESS_DENIED;
                }
                full_upper
            }
            RegOverlayMatch::OwnBoxOverlay {
                logical_key: Some(logical),
            } => logical,
            RegOverlayMatch::OwnBoxOverlay { logical_key: None } => return STATUS_SUCCESS,
            RegOverlayMatch::OtherBoxOverlay => {
                BOX_TABLE.record_denied_open(pid);
                return STATUS_ACCESS_DENIED;
            }
        };
        if classify_registry_path(&logical_upper) == RegDecision::DenyHostSecret {
            BOX_TABLE.record_denied_open(pid);
            return STATUS_ACCESS_DENIED;
        }
        return STATUS_SUCCESS;
    }

    if resolve_own_cow_overlay(pid, box_id, info.object).is_err() {
        return STATUS_ACCESS_DENIED;
    }
    BOX_TABLE.bump_reg_generation(pid);
    STATUS_SUCCESS
}

fn handle_pre_rename_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegRenameKeyInformation,
) -> NtStatus {
    let Ok((logical, _)) = resolve_own_cow_overlay(pid, box_id, info.object) else {
        return STATUS_ACCESS_DENIED;
    };
    let Ok(Some(new_leaf)) = read_unicode_string(info.new_name) else {
        BOX_TABLE.record_denied_open(pid);
        return STATUS_ACCESS_DENIED;
    };
    if new_leaf.contains(&(b'\\' as u16)) {
        BOX_TABLE.record_denied_open(pid);
        return STATUS_ACCESS_DENIED;
    }
    let Some(slash) = logical.iter().rposition(|&c| c == b'\\' as u16) else {
        BOX_TABLE.record_denied_open(pid);
        return STATUS_ACCESS_DENIED;
    };
    let Some(renamed_logical) = normalize_reg_path(Some(&logical[..slash]), Some(&new_leaf)) else {
        BOX_TABLE.record_denied_open(pid);
        return STATUS_ACCESS_DENIED;
    };
    if classify_registry_path(&renamed_logical) != RegDecision::OverlayCoW {
        BOX_TABLE.record_denied_open(pid);
        return STATUS_ACCESS_DENIED;
    }
    let Ok(ctx_ptr) = try_box_raw(PendingRegRename {
        box_id: *box_id,
        src_logical: logical,
        dst_logical: renamed_logical,
    }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    info.call_context = ctx_ptr;
    STATUS_SUCCESS
}

fn handle_post_rename_key(info: &mut RegPostOperationInformation) -> NtStatus {
    if info.call_context.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `call_context` was populated once by `handle_pre_rename_key`.
    let pending = unsafe { reclaim_raw::<PendingRegRename>(info.call_context) };
    info.call_context = null_mut();
    if info.status >= 0 {
        BOX_TABLE.commit_reg_rename(pending.box_id, &pending.src_logical, pending.dst_logical);
    }
    STATUS_SUCCESS
}

fn ensure_overlay_key(box_id: &[u8; 16], nt_key: &[u16]) -> Result<(), NtStatus> {
    let mut disp = 0u32;
    let _h = open_or_create_overlay_key(box_id, nt_key, true, KEY_ALL_ACCESS, &mut disp)?;
    Ok(())
}

pub(super) fn open_key_by_scope(
    box_id: Option<&[u8; 16]>,
    nt_key: &[u16],
    desired_access: u32,
) -> Result<KernelKeyHandle, NtStatus> {
    let mut disp = 0u32;
    match box_id {
        Some(bid) => open_or_create_overlay_key(bid, nt_key, false, desired_access, &mut disp),
        None => open_or_create_key(nt_key, false, desired_access, &mut disp),
    }
}

pub(super) fn open_or_create_overlay_key(
    box_id: &[u8; 16],
    overlay_nt_key: &[u16],
    create: bool,
    desired_access: u32,
    out_disp: &mut u32,
) -> Result<KernelKeyHandle, NtStatus> {
    let Some(root) = box_reg_root_upper(box_id) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let rel_path = if overlay_nt_key == root.as_slice() {
        &[][..]
    } else if overlay_nt_key.len() > root.len() + 1
        && overlay_nt_key[..root.len()] == *root
        && overlay_nt_key[root.len()] == b'\\' as u16
    {
        &overlay_nt_key[root.len() + 1..]
    } else {
        return Err(STATUS_ACCESS_DENIED);
    };
    let Some(hive_root) = BOX_TABLE.hive_root_for_box(*box_id) else {
        return Err(STATUS_ACCESS_DENIED);
    };
    open_key_with_root(hive_root.0, rel_path, create, desired_access, out_disp)
}

pub(super) fn open_or_create_key(
    nt_key: &[u16],
    create: bool,
    desired_access: u32,
    out_disp: &mut u32,
) -> Result<KernelKeyHandle, NtStatus> {
    open_key_with_root(null_mut(), nt_key, create, desired_access, out_disp)
}

fn open_key_with_root(
    root_dir: *mut c_void,
    nt_or_rel_key: &[u16],
    create: bool,
    desired_access: u32,
    out_disp: &mut u32,
) -> Result<KernelKeyHandle, NtStatus> {
    with_nt_rel_object_attributes(root_dir, nt_or_rel_key, Err(STATUS_ACCESS_DENIED), |oa| {
        let mut handle: *mut c_void = null_mut();
        // SAFETY: PASSIVE_LEVEL kernel-mode key open/create (`OBJ_KERNEL_HANDLE`).
        let st = if create {
            unsafe { ZwCreateKey(&mut handle, desired_access, oa, 0, null_mut(), 0, out_disp) }
        } else {
            unsafe { ZwOpenKey(&mut handle, desired_access, oa) }
        };
        if st < 0 || handle.is_null() {
            Err(if st < 0 { st } else { STATUS_ACCESS_DENIED })
        } else {
            Ok(KernelKeyHandle(handle))
        }
    })
}

fn query_key_object_name(key_obj: *mut c_void) -> Result<Option<Vec<u16>>, NtStatus> {
    if key_obj.is_null() {
        return Ok(None);
    }
    let mut cookie = current_reg_cookie()?;
    let mut name_ptr: *const UnicodeString = null();
    // SAFETY: `key_obj` is a valid registry key object from the `Cm` callback.
    let st =
        unsafe { CmCallbackGetKeyObjectIDEx(&mut cookie, key_obj, null_mut(), &mut name_ptr, 0) };
    if st < 0 || name_ptr.is_null() {
        return Err(if st < 0 { st } else { STATUS_ACCESS_DENIED });
    }
    let out = read_unicode_string(name_ptr);
    // SAFETY: Releases the exact `PCUNICODE_STRING` returned by `CmCallbackGetKeyObjectIDEx`.
    unsafe { CmCallbackReleaseKeyObjectIDEx(name_ptr) };
    out
}

pub(super) fn read_unicode_string(ptr: *const UnicodeString) -> Result<Option<Vec<u16>>, NtStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: `ptr` points to a valid kernel `UNICODE_STRING`.
    let us = unsafe { *ptr };
    let len = (us.length / 2) as usize;
    if len == 0 {
        return Ok(None);
    }
    if us.buffer.is_null() {
        return Err(STATUS_ACCESS_DENIED);
    }
    // SAFETY: `us.buffer` holds `len` resident UTF-16 code units.
    let slice = unsafe { &*slice_from_raw_parts(us.buffer, len) };
    let out = try_clone_u16(slice).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    Ok(Some(out))
}

//! Ring 0 registry virtualization via `CmRegisterCallbackEx` and
//! `STATUS_CALLBACK_BYPASS` backed by per-box private hives mounted at
//! `\REGISTRY\MACHINE\HOLTBOX_<box_hex>`.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null, null_mut, slice_from_raw_parts};
use core::sync::atomic::{AtomicI64, Ordering};

use holt_vfs_core::{
    REG_KEY_READ, RegDecision, RegOverlayMatch, classify_reg_overlay, classify_registry_path,
    map_reg_to_overlay, normalize_reg_granted_access, normalize_reg_path, reg_ancestor_keys,
};

use super::ffi::{
    CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
    CmUnRegisterCallback, ExGetPreviousMode, KEY_ALL_ACCESS, KEY_WRITE_MASK, NtStatus,
    OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, ObReferenceObjectByHandle, ObjectAttributes,
    PsGetCurrentProcessId, REG_NT_PRE_CREATE_KEY_EX, REG_NT_PRE_DELETE_KEY, REG_NT_PRE_OPEN_KEY_EX,
    RegCreateKeyInformationV1, RegDeleteKeyInformation, STATUS_ACCESS_DENIED,
    STATUS_CALLBACK_BYPASS, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, UnicodeString, ZwClose,
    ZwCreateKey, ZwOpenKey,
};
use super::state::BOX_TABLE;

// Altitude `"135420"` in UTF-16 matching our minifilter altitude.
static REG_ALTITUDE: [u16; 6] = [
    b'1' as u16,
    b'3' as u16,
    b'5' as u16,
    b'4' as u16,
    b'2' as u16,
    b'0' as u16,
];

static REG_COOKIE: AtomicI64 = AtomicI64::new(0);

struct KernelKeyHandle(*mut c_void);

impl Drop for KernelKeyHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` at PASSIVE_LEVEL.
            unsafe { ZwClose(self.0) };
        }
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
    // Never intercept kernel-mode registry operations (including our own `ZwCreateKey` calls).
    // SAFETY: Callable at PASSIVE_LEVEL.
    if unsafe { ExGetPreviousMode() } == 0 {
        return STATUS_SUCCESS;
    }

    let notify = arg1 as usize;
    if !matches!(
        notify,
        REG_NT_PRE_CREATE_KEY_EX | REG_NT_PRE_OPEN_KEY_EX | REG_NT_PRE_DELETE_KEY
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
            // SAFETY: `arg2` is `PREG_CREATE_KEY_INFORMATION_V1` for `RegNtPreCreateKeyEx`.
            let info = unsafe { &mut *arg2.cast::<RegCreateKeyInformationV1>() };
            handle_create_or_open(pid, &box_id, info, true)
        }
        REG_NT_PRE_OPEN_KEY_EX => {
            // SAFETY: `arg2` is `PREG_OPEN_KEY_INFORMATION_V1` for `RegNtPreOpenKeyEx`.
            let info = unsafe { &mut *arg2.cast::<RegCreateKeyInformationV1>() };
            handle_create_or_open(pid, &box_id, info, false)
        }
        REG_NT_PRE_DELETE_KEY => {
            // SAFETY: `arg2` is `PREG_DELETE_KEY_INFORMATION` for `RegNtPreDeleteKey`.
            let info = unsafe { &*arg2.cast::<RegDeleteKeyInformation>() };
            handle_delete_key(pid, &box_id, info)
        }
        _ => STATUS_SUCCESS,
    }
}

fn handle_create_or_open(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegCreateKeyInformationV1,
    is_create: bool,
) -> NtStatus {
    let root_name = query_key_object_name(info.root_object);
    let rel_name = read_unicode_string(info.complete_name);
    let Some(full_upper) = normalize_reg_path(root_name.as_deref(), rel_name.as_deref()) else {
        return STATUS_SUCCESS;
    };

    // Resolve relative paths under already-redirected overlay handles back to
    // their logical host key so policy checks and host read-fallback still apply.
    let (logical_upper, from_overlay) = match classify_reg_overlay(&full_upper, box_id) {
        RegOverlayMatch::HostKey => (full_upper, false),
        RegOverlayMatch::OwnBoxOverlay {
            logical_key: Some(logical),
        } => (logical, true),
        RegOverlayMatch::OwnBoxOverlay { logical_key: None } => {
            let is_write = is_create || (info.desired_access & KEY_WRITE_MASK) != 0;
            return if is_write {
                STATUS_ACCESS_DENIED
            } else {
                STATUS_SUCCESS
            };
        }
        RegOverlayMatch::OtherBoxOverlay => {
            BOX_TABLE.record_denied_open(pid);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    };

    let is_write = is_create || (info.desired_access & KEY_WRITE_MASK) != 0;
    match classify_registry_path(&logical_upper) {
        RegDecision::DenyHostSecret => {
            BOX_TABLE.record_denied_open(pid);
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        RegDecision::ReadOnlySystem => {
            if is_write {
                BOX_TABLE.record_denied_open(pid);
                STATUS_ACCESS_DENIED
            } else if from_overlay {
                redirect_to_host_readonly(info, &logical_upper)
            } else {
                STATUS_SUCCESS
            }
        }
        RegDecision::OverlayCoW => {
            let (is_promoted, is_base_hidden) = BOX_TABLE.reg_state_for_pid(pid, &logical_upper);
            if !is_create && !is_write && !is_promoted {
                if is_base_hidden {
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
                if from_overlay {
                    let st = redirect_to_host_readonly(info, &logical_upper);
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
            redirect_to_overlay(pid, box_id, info, &logical_upper, is_create || is_write)
        }
    }
}

fn redirect_to_host_readonly(info: &mut RegCreateKeyInformationV1, host_key: &[u16]) -> NtStatus {
    if info.result_object.is_null() {
        return STATUS_ACCESS_DENIED;
    }
    let mut disp = 2u32;
    let handle = match open_or_create_key(host_key, false, REG_KEY_READ, &mut disp) {
        Ok(h) => h,
        Err(st) => return st,
    };
    complete_bypass_with_handle(info, handle, disp, true)
}

fn redirect_to_overlay(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut RegCreateKeyInformationV1,
    full_upper: &[u16],
    create_if_missing: bool,
) -> NtStatus {
    if info.result_object.is_null() {
        return STATUS_ACCESS_DENIED;
    }
    let Some(overlay_key) = map_reg_to_overlay(box_id, full_upper) else {
        return STATUS_ACCESS_DENIED;
    };

    if create_if_missing {
        let Some(ancestors) = reg_ancestor_keys(box_id, &overlay_key) else {
            return STATUS_ACCESS_DENIED;
        };
        for anc in &ancestors {
            if ensure_overlay_key(anc).is_err() {
                return STATUS_ACCESS_DENIED;
            }
        }
    }

    let mut disp: u32 = 2; // REG_OPENED_EXISTING_KEY
    let handle =
        match open_or_create_key(&overlay_key, create_if_missing, KEY_ALL_ACCESS, &mut disp) {
            Ok(h) => h,
            Err(st) => return st,
        };

    let status = complete_bypass_with_handle(info, handle, disp, false);
    if status == STATUS_CALLBACK_BYPASS && create_if_missing {
        BOX_TABLE.mark_reg_promoted(pid, full_upper.to_vec());
    }
    status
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

fn handle_delete_key(pid: u32, box_id: &[u8; 16], info: &RegDeleteKeyInformation) -> NtStatus {
    let Some(raw_name) = query_key_object_name(info.object) else {
        return STATUS_SUCCESS;
    };
    let Some(full_upper) = normalize_reg_path(None, Some(&raw_name)) else {
        return STATUS_SUCCESS;
    };
    match classify_reg_overlay(&full_upper, box_id) {
        RegOverlayMatch::OwnBoxOverlay {
            logical_key: Some(logical),
        } => {
            BOX_TABLE.mark_reg_tombstone(pid, logical);
            STATUS_SUCCESS
        }
        RegOverlayMatch::OwnBoxOverlay { logical_key: None } => STATUS_ACCESS_DENIED,
        RegOverlayMatch::OtherBoxOverlay => STATUS_ACCESS_DENIED,
        RegOverlayMatch::HostKey => match classify_registry_path(&full_upper) {
            RegDecision::OverlayCoW => {
                BOX_TABLE.mark_reg_tombstone(pid, full_upper);
                STATUS_CALLBACK_BYPASS
            }
            RegDecision::DenyHostSecret | RegDecision::ReadOnlySystem => STATUS_ACCESS_DENIED,
        },
    }
}

fn ensure_overlay_key(nt_key: &[u16]) -> Result<(), NtStatus> {
    let mut disp = 0u32;
    let _h = open_or_create_key(nt_key, true, KEY_ALL_ACCESS, &mut disp)?;
    Ok(())
}

fn open_or_create_key(
    nt_key: &[u16],
    create: bool,
    desired_access: u32,
    out_disp: &mut u32,
) -> Result<KernelKeyHandle, NtStatus> {
    let byte_len = nt_key
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(STATUS_ACCESS_DENIED)?;
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: nt_key.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut handle: *mut c_void = null_mut();
    // SAFETY: PASSIVE_LEVEL kernel-mode key open/create (`OBJ_KERNEL_HANDLE`).
    let st = if create {
        unsafe {
            ZwCreateKey(
                &mut handle,
                desired_access,
                &mut oa,
                0,
                null_mut(),
                0,
                out_disp,
            )
        }
    } else {
        unsafe { ZwOpenKey(&mut handle, desired_access, &mut oa) }
    };
    if st < 0 || handle.is_null() {
        return Err(if st < 0 { st } else { STATUS_ACCESS_DENIED });
    }
    Ok(KernelKeyHandle(handle))
}

fn query_key_object_name(key_obj: *mut c_void) -> Option<Vec<u16>> {
    if key_obj.is_null() {
        return None;
    }
    let mut cookie = REG_COOKIE.load(Ordering::Acquire);
    if cookie == 0 {
        return None;
    }
    let mut name_ptr: *const UnicodeString = null();
    // SAFETY: `key_obj` is a valid registry key object from the `Cm` callback.
    let st =
        unsafe { CmCallbackGetKeyObjectIDEx(&mut cookie, key_obj, null_mut(), &mut name_ptr, 0) };
    if st < 0 || name_ptr.is_null() {
        return None;
    }
    let out = read_unicode_string(name_ptr);
    // SAFETY: Releases the exact `PCUNICODE_STRING` returned by `CmCallbackGetKeyObjectIDEx`.
    unsafe { CmCallbackReleaseKeyObjectIDEx(name_ptr) };
    out
}

fn read_unicode_string(ptr: *const UnicodeString) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` points to a valid kernel `UNICODE_STRING`.
    let us = unsafe { *ptr };
    let len = (us.length / 2) as usize;
    if us.buffer.is_null() || len == 0 {
        return None;
    }
    // SAFETY: `us.buffer` holds `len` resident UTF-16 code units.
    let slice = unsafe { &*slice_from_raw_parts(us.buffer, len) };
    let mut out = Vec::new();
    out.try_reserve_exact(len).ok()?;
    out.extend_from_slice(slice);
    Some(out)
}

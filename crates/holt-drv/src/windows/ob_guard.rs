//! Outbound-only process/thread handle guard via `ObRegisterCallbacks`.
//!
//! Anti-BYOVD invariant: handles opened by non-sandboxed host processes
//! (including EDR/AV scanners and `holt-svc`) are never modified. Only callers
//! confined in a sandbox have dangerous access rights stripped when targeting a
//! process or thread outside their own sandbox.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null_mut, slice_from_raw_parts};

use super::ffi::{
    DESKTOP_DENY_OUTBOUND_MASK, DESKTOP_OWN_DENY_MASK, ExDesktopObjectType, NtStatus,
    OB_FLT_REGISTRATION_VERSION, OB_OPERATION_HANDLE_CREATE, OB_OPERATION_HANDLE_DUPLICATE,
    OB_PREOP_SUCCESS, ObCallbackRegistration, ObOperationRegistration, ObPreOperationInformation,
    ObQueryNameString, ObRegisterCallbacks, ObUnRegisterCallbacks, ObjectNameInformation,
    PROCESS_DENY_OUTBOUND_MASK, PsGetCurrentProcessId, PsGetProcessId, PsGetThreadProcessId,
    PsProcessType, PsThreadType, THREAD_DENY_OUTBOUND_MASK, UnicodeString,
};
use super::state::BOX_TABLE;

// Altitude `"135420"` in UTF-16.
static OB_ALTITUDE: [u16; 6] = [
    b'1' as u16,
    b'3' as u16,
    b'5' as u16,
    b'4' as u16,
    b'2' as u16,
    b'0' as u16,
];

pub fn register(out_handle: &mut *mut c_void) -> NtStatus {
    // SAFETY: `PsProcessType`, `PsThreadType`, and `ExDesktopObjectType` are
    // kernel-exported `POBJECT_TYPE*` symbols resident for the OS lifetime.
    let mut ops = [
        ObOperationRegistration {
            object_type: unsafe { &PsProcessType },
            operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            pre_operation: Some(on_pre_process_handle),
            post_operation: null_mut(),
        },
        ObOperationRegistration {
            object_type: unsafe { &PsThreadType },
            operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            pre_operation: Some(on_pre_thread_handle),
            post_operation: null_mut(),
        },
        ObOperationRegistration {
            object_type: unsafe { &ExDesktopObjectType },
            operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            pre_operation: Some(on_pre_desktop_handle),
            post_operation: null_mut(),
        },
    ];

    let mut reg = ObCallbackRegistration {
        version: OB_FLT_REGISTRATION_VERSION,
        operation_registration_count: ops.len() as u16,
        altitude: UnicodeString::from_static(&OB_ALTITUDE),
        registration_context: null_mut(),
        operation_registration: ops.as_mut_ptr(),
    };

    // SAFETY: Running at PASSIVE_LEVEL during `DriverEntry`; `holt.sys` is
    // linked with `/INTEGRITYCHECK` and `reg`/`ops` remain valid until
    // `ObRegisterCallbacks` copies them and returns.
    unsafe { ObRegisterCallbacks(&mut reg, out_handle) }
}

pub fn unregister(handle: *mut c_void) {
    if !handle.is_null() {
        // SAFETY: Running at PASSIVE_LEVEL during `FilterUnload` or init
        // rollback with the exact handle returned by `ObRegisterCallbacks`.
        unsafe { ObUnRegisterCallbacks(handle) };
    }
}

/// Returns `(caller_pid, caller_box)` when `info` represents a user-mode
/// handle operation originating from a confined process.
unsafe fn guarded_caller_context(info: *mut ObPreOperationInformation) -> Option<(u32, [u8; 16])> {
    if info.is_null() {
        return None;
    }
    // SAFETY: `info` is valid for the duration of the pre-operation callback.
    let info_ref = unsafe { &*info };
    if (info_ref.flags & 1) != 0 {
        // Never interfere with kernel-mode handles (`KernelHandle == 1`).
        return None;
    }

    // SAFETY: Callable at IRQL <= DISPATCH_LEVEL.
    let caller_pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let caller_box = BOX_TABLE.box_id_for_pid(caller_pid)?;
    Some((caller_pid, caller_box))
}

unsafe fn apply_deny_mask(info: *mut ObPreOperationInformation, deny_mask: u32) {
    // SAFETY: Caller verified `info` is non-null and valid for this callback.
    let info_ref = unsafe { &*info };
    if !info_ref.parameters.is_null() {
        // SAFETY: `parameters` begins with `DesiredAccess` for both create and duplicate.
        unsafe {
            (*info_ref.parameters).desired_access &= !deny_mask;
        }
    }
}

/// Strips `deny_mask` on outbound handle creates/duplicates when the caller is
/// confined and `target_pid` is outside the caller's sandbox.
unsafe fn strip_outbound_rights(
    info: *mut ObPreOperationInformation,
    deny_mask: u32,
    resolve_target_pid: unsafe fn(*mut c_void) -> u32,
) -> i32 {
    let Some((caller_pid, caller_box)) = (unsafe { guarded_caller_context(info) }) else {
        return OB_PREOP_SUCCESS;
    };
    // SAFETY: `info` is non-null per `guarded_caller_context` and `object` matches `POBJECT_TYPE`.
    let target_pid = unsafe { resolve_target_pid((*info).object) };
    if target_pid == caller_pid || BOX_TABLE.box_id_for_pid(target_pid) == Some(caller_box) {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: `info` is valid for this callback.
    unsafe { apply_deny_mask(info, deny_mask) };
    OB_PREOP_SUCCESS
}

/// Computes the desktop access mask to strip: allows `DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS`
/// on the caller's own `HoltDesk_<12-hex>` desktop while blocking all other desktops (`Default`,
/// other boxes) with full `DESKTOP_DENY_OUTBOUND_MASK`. Fails closed on any query error.
fn desktop_deny_mask(desktop_obj: *mut c_void, caller_box: &[u8; 16]) -> u32 {
    if desktop_obj.is_null() {
        return DESKTOP_DENY_OUTBOUND_MASK;
    }
    let mut raw_buf = [0u64; 64]; // 512 bytes, 8-byte aligned for `OBJECT_NAME_INFORMATION`.
    let buf_bytes = (raw_buf.len() * size_of::<u64>()) as u32;
    let info_ptr = raw_buf.as_mut_ptr().cast::<ObjectNameInformation>();
    let mut ret_len: u32 = 0;
    // SAFETY: `ObRegisterCallbacks` runs at `PASSIVE_LEVEL`/`APC_LEVEL` with a valid
    // `ExDesktopObjectType` object and resident 512-byte stack buffer.
    let st = unsafe { ObQueryNameString(desktop_obj, info_ptr, buf_bytes, &mut ret_len) };
    if st < 0 {
        return DESKTOP_DENY_OUTBOUND_MASK;
    }
    // SAFETY: `ObQueryNameString` succeeded and initialized `ObjectNameInformation`.
    let name = unsafe { (*info_ptr).name };
    let unit_len = (name.length / 2) as usize;
    if name.buffer.is_null() || unit_len == 0 || (name.length & 1) != 0 {
        return DESKTOP_DENY_OUTBOUND_MASK;
    }
    let buf_start = raw_buf.as_ptr() as usize;
    let buf_end = buf_start + buf_bytes as usize;
    let str_start = name.buffer as usize;
    let Some(str_end) = str_start.checked_add(name.length as usize) else {
        return DESKTOP_DENY_OUTBOUND_MASK;
    };
    if str_start < buf_start || str_end > buf_end {
        return DESKTOP_DENY_OUTBOUND_MASK;
    }
    // SAFETY: Bounds inside `raw_buf` and UTF-16 alignment verified above.
    let full = unsafe { &*slice_from_raw_parts(name.buffer, unit_len) };
    let leaf = match full.iter().rposition(|&cu| cu == b'\\' as u16) {
        Some(idx) => &full[idx + 1..],
        None => full,
    };
    if is_own_box_desktop(leaf, caller_box) {
        DESKTOP_OWN_DENY_MASK
    } else {
        DESKTOP_DENY_OUTBOUND_MASK
    }
}

/// Returns `true` iff `leaf` is case-insensitively `HoltDesk_<12 lowercase/uppercase hex chars of caller_box[..6]>`.
fn is_own_box_desktop(leaf: &[u16], caller_box: &[u8; 16]) -> bool {
    const PREFIX: &[u8] = b"HOLTDESK_";
    const HEX_BYTES: usize = 6;
    if leaf.len() != PREFIX.len() + HEX_BYTES * 2 {
        return false;
    }
    for (&cu, &expected) in leaf[..PREFIX.len()].iter().zip(PREFIX.iter()) {
        if cu > 0x7F || (cu as u8).to_ascii_uppercase() != expected {
            return false;
        }
    }
    const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";
    for (i, &byte) in caller_box[..HEX_BYTES].iter().enumerate() {
        let hi = leaf[PREFIX.len() + i * 2];
        let lo = leaf[PREFIX.len() + i * 2 + 1];
        if hi > 0x7F || lo > 0x7F {
            return false;
        }
        if (hi as u8).to_ascii_uppercase() != UPPER_HEX[(byte >> 4) as usize]
            || (lo as u8).to_ascii_uppercase() != UPPER_HEX[(byte & 0x0F) as usize]
        {
            return false;
        }
    }
    true
}

/// # Safety
/// Invoked by Object Manager at `PASSIVE_LEVEL`/`APC_LEVEL` with valid `info`.
unsafe extern "system" fn on_pre_process_handle(
    _ctx: *mut c_void,
    info: *mut ObPreOperationInformation,
) -> i32 {
    unsafe fn pid_of_process(obj: *mut c_void) -> u32 {
        unsafe { PsGetProcessId(obj) as usize as u32 }
    }
    // SAFETY: `info` is a valid `PsProcessType` pre-operation payload.
    unsafe { strip_outbound_rights(info, PROCESS_DENY_OUTBOUND_MASK, pid_of_process) }
}

/// # Safety
/// Invoked by Object Manager at `PASSIVE_LEVEL`/`APC_LEVEL` with valid `info`.
unsafe extern "system" fn on_pre_thread_handle(
    _ctx: *mut c_void,
    info: *mut ObPreOperationInformation,
) -> i32 {
    unsafe fn pid_of_thread(obj: *mut c_void) -> u32 {
        unsafe { PsGetThreadProcessId(obj) as usize as u32 }
    }
    // SAFETY: `info` is a valid `PsThreadType` pre-operation payload.
    unsafe { strip_outbound_rights(info, THREAD_DENY_OUTBOUND_MASK, pid_of_thread) }
}

/// # Safety
/// Invoked by Object Manager at `PASSIVE_LEVEL`/`APC_LEVEL` with valid `info`.
unsafe extern "system" fn on_pre_desktop_handle(
    _ctx: *mut c_void,
    info: *mut ObPreOperationInformation,
) -> i32 {
    let Some((_, caller_box)) = (unsafe { guarded_caller_context(info) }) else {
        return OB_PREOP_SUCCESS;
    };
    // SAFETY: `info` is non-null per `guarded_caller_context` and `object` is an `ExDesktopObjectType`.
    let deny_mask = desktop_deny_mask(unsafe { (*info).object }, &caller_box);
    // SAFETY: `info` is valid for this callback.
    unsafe { apply_deny_mask(info, deny_mask) };
    OB_PREOP_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::is_own_box_desktop;

    fn u16s(s: &str) -> alloc::vec::Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn matches_own_holtdesk_12_hex_prefix_case_insensitively() {
        let box_id = [
            0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
            0x70, 0x80,
        ];
        assert!(is_own_box_desktop(&u16s("HoltDesk_abcdef012345"), &box_id));
        assert!(is_own_box_desktop(&u16s("HOLTDESK_ABCDEF012345"), &box_id));
        assert!(!is_own_box_desktop(&u16s("Default"), &box_id));
        assert!(!is_own_box_desktop(
            &u16s("HoltDesk_abcdef0123456789"),
            &box_id
        ));
        assert!(!is_own_box_desktop(&u16s("HoltDesk_abcdef012346"), &box_id));
    }
}

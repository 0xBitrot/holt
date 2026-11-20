//! Outbound-only process/thread handle guard via `ObRegisterCallbacks`.
//!
//! Anti-BYOVD invariant: handles opened by non-sandboxed host processes
//! (including EDR/AV scanners and `holt-svc`) are never modified. Only callers
//! confined in a sandbox have dangerous access rights stripped when targeting a
//! process or thread outside their own sandbox.

use core::ffi::c_void;
use core::ptr::null_mut;

use super::ffi::{
    NtStatus, OB_FLT_REGISTRATION_VERSION, OB_OPERATION_HANDLE_CREATE,
    OB_OPERATION_HANDLE_DUPLICATE, OB_PREOP_SUCCESS, ObCallbackRegistration,
    ObOperationRegistration, ObPreOperationInformation, ObRegisterCallbacks, ObUnRegisterCallbacks,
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
    // SAFETY: `PsProcessType` and `PsThreadType` are kernel-exported `POBJECT_TYPE*`
    // symbols resident for the entire OS lifetime.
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

/// # Safety
/// Invoked by Object Manager at `PASSIVE_LEVEL`/`APC_LEVEL` with valid `info`.
unsafe extern "system" fn on_pre_process_handle(
    _ctx: *mut c_void,
    info: *mut ObPreOperationInformation,
) -> i32 {
    if info.is_null() {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: `info` is valid for the duration of the callback.
    let info_ref = unsafe { &*info };
    if (info_ref.flags & 1) != 0 {
        // Never interfere with kernel-mode handles (`KernelHandle == 1`).
        return OB_PREOP_SUCCESS;
    }

    // SAFETY: Callable at IRQL <= DISPATCH_LEVEL.
    let caller_pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some(caller_box) = BOX_TABLE.box_id_for_pid(caller_pid) else {
        // Non-sandboxed host/EDR caller: strictly untouched.
        return OB_PREOP_SUCCESS;
    };

    // SAFETY: `info_ref.object` is a valid `PEPROCESS` for `PsProcessType`.
    let target_pid = unsafe { PsGetProcessId(info_ref.object) } as usize as u32;
    if target_pid == caller_pid || BOX_TABLE.box_id_for_pid(target_pid) == Some(caller_box) {
        return OB_PREOP_SUCCESS;
    }

    if !info_ref.parameters.is_null() {
        // SAFETY: `parameters` points to `OB_PRE_CREATE_HANDLE_INFORMATION` or
        // `OB_PRE_DUPLICATE_HANDLE_INFORMATION`, both starting with `DesiredAccess`.
        unsafe {
            (*info_ref.parameters).desired_access &= !PROCESS_DENY_OUTBOUND_MASK;
        }
    }
    OB_PREOP_SUCCESS
}

/// # Safety
/// Invoked by Object Manager at `PASSIVE_LEVEL`/`APC_LEVEL` with valid `info`.
unsafe extern "system" fn on_pre_thread_handle(
    _ctx: *mut c_void,
    info: *mut ObPreOperationInformation,
) -> i32 {
    if info.is_null() {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: `info` is valid for the duration of the callback.
    let info_ref = unsafe { &*info };
    if (info_ref.flags & 1) != 0 {
        return OB_PREOP_SUCCESS;
    }

    // SAFETY: Callable at IRQL <= DISPATCH_LEVEL.
    let caller_pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let Some(caller_box) = BOX_TABLE.box_id_for_pid(caller_pid) else {
        return OB_PREOP_SUCCESS;
    };

    // SAFETY: `info_ref.object` is a valid `PETHREAD` for `PsThreadType`.
    let target_pid = unsafe { PsGetThreadProcessId(info_ref.object) } as usize as u32;
    if target_pid == caller_pid || BOX_TABLE.box_id_for_pid(target_pid) == Some(caller_box) {
        return OB_PREOP_SUCCESS;
    }

    if !info_ref.parameters.is_null() {
        // SAFETY: `parameters` begins with `DesiredAccess` for both create and duplicate.
        unsafe {
            (*info_ref.parameters).desired_access &= !THREAD_DENY_OUTBOUND_MASK;
        }
    }
    OB_PREOP_SUCCESS
}

//! Process lineage propagation via `PsSetCreateProcessNotifyRoutineEx`.

use core::ffi::c_void;

use super::ffi::{
    NtStatus, PsCreateNotifyInfo, PsGetProcessCreateTimeQuadPart, PsSetCreateProcessNotifyRoutineEx,
};
use super::state::BOX_TABLE;

pub fn register() -> NtStatus {
    // SAFETY: Running at PASSIVE_LEVEL during `DriverEntry`; callback signature
    // matches `PCREATE_PROCESS_NOTIFY_ROUTINE_EX` and `holt.sys` is linked with
    // `/INTEGRITYCHECK`.
    unsafe { PsSetCreateProcessNotifyRoutineEx(on_process_notify, 0) }
}

pub fn unregister() {
    // SAFETY: Running at PASSIVE_LEVEL during `FilterUnload` or init rollback;
    // removes the exact callback registered above before state is freed.
    let _ = unsafe { PsSetCreateProcessNotifyRoutineEx(on_process_notify, 1) };
}

/// # Safety
/// Invoked by the Windows kernel process manager at `PASSIVE_LEVEL` with valid
/// `EPROCESS` and PID handles (`create_info` non-null on creation, null on exit).
unsafe extern "system" fn on_process_notify(
    process: *mut c_void,
    process_id: *mut c_void,
    create_info: *mut PsCreateNotifyInfo,
) {
    let pid = process_id as usize as u32;
    if create_info.is_null() {
        BOX_TABLE.detach_pid(pid);
        return;
    }

    // SAFETY: Non-null `create_info` is provided by the kernel for the lifetime
    // of this notification callback. Check both `parent_process_id` and
    // `creating_process_id` (`CreatingThreadId.UniqueProcess`) so spoofing
    // `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` cannot escape confinement.
    let parent_pid = unsafe { (*create_info).parent_process_id } as usize as u32;
    let creator_pid = unsafe { (*create_info).creating_process_id } as usize as u32;
    if parent_pid <= 4 && creator_pid <= 4 {
        return;
    }

    // SAFETY: `process` is a valid kernel `EPROCESS` pointer for the created process.
    let creation_time = unsafe { PsGetProcessCreateTimeQuadPart(process) } as u64;
    let st = BOX_TABLE.attach_child_if_parent_confined(creator_pid, parent_pid, pid, creation_time);
    if st < 0 {
        // SAFETY: `create_info` is non-null and writable for the duration of this
        // creation notification; a failure `CreationStatus` makes the kernel
        // abort creating the untracked child.
        unsafe { (*create_info).creation_status = st };
    }
}

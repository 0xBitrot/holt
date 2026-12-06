//! Windows 11 `x86_64` Ring 0 containment driver (`holt.sys`).
//!
//! Coordinates `FltMgr` filesystem/NPFS filtering, `SYSTEM`-only control port,
//! `PsSetCreateProcessNotifyRoutineEx` lineage tracking, `ObRegisterCallbacks`
//! outbound handle stripping, and WFP network kill-switch callouts with
//! deterministic reverse-order teardown on unload.

mod cow;
mod dir_enum;
mod ffi;
mod flt;
mod flt_overlay;
mod meta;
mod ob_guard;
mod port;
mod process;
mod reg;
mod reg_enum;
mod sparse;
mod state;
mod wfp;

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicPtr, Ordering};

use ffi::{
    ExAllocatePool2, ExFreePoolWithTag, FLT_CONTEXT_END, FLT_REGISTRATION_VERSION,
    FLT_STREAM_CONTEXT, FLT_STREAMHANDLE_CONTEXT, FLTFL_REGISTRATION_SUPPORT_NPFS_MSFS,
    FltContextRegistration, FltOperationRegistration, FltRegisterFilter, FltRegistration,
    FltStartFiltering, FltUnregisterFilter, IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
    IRP_MJ_CLEANUP, IRP_MJ_CREATE, IRP_MJ_CREATE_MAILSLOT, IRP_MJ_CREATE_NAMED_PIPE,
    IRP_MJ_DIRECTORY_CONTROL, IRP_MJ_FILE_SYSTEM_CONTROL, IRP_MJ_OPERATION_END, IRP_MJ_READ,
    IRP_MJ_SET_INFORMATION, IRP_MJ_WRITE, NtStatus, POOL_FLAG_NON_PAGED, POOL_TAG,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};
use state::BOX_TABLE;
use wfp::WfpHandles;

/// Default test minifilter altitude in `FSFilter Virtualization` (`130000`..=`139999`).
pub const DEFAULT_ALTITUDE: &str = "135420";

/// Non-executable non-paged kernel pool allocator backing `alloc` in Ring 0.
pub struct KernelPoolAllocator;

// SAFETY: `alloc` returns either null or a non-overlapping, zeroed, non-paged
// pool block aligned to at least `layout.align()` (up to 16 bytes on x64
// Windows when size >= 16), and `dealloc` frees the exact matching allocation
// with `POOL_TAG`.
unsafe impl GlobalAlloc for KernelPoolAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        if layout.align() > 16 {
            return null_mut();
        }
        let alloc_size = layout.size().max(16);
        // SAFETY: Valid at IRQL <= DISPATCH_LEVEL; `POOL_FLAG_NON_PAGED` returns
        // resident, non-executable memory or NULL on OOM.
        let ptr = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, alloc_size, POOL_TAG) };
        ptr.cast::<u8>()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` was allocated with `POOL_TAG` in `alloc` and is freed
        // at IRQL <= DISPATCH_LEVEL.
        unsafe { ExFreePoolWithTag(ptr.cast::<c_void>(), POOL_TAG) };
    }
}

#[cfg(not(test))]
#[global_allocator]
static KERNEL_ALLOCATOR: KernelPoolAllocator = KernelPoolAllocator;

#[repr(C)]
struct DriverState {
    filter_handle: *mut c_void,
    server_port: *mut c_void,
    ob_handle: *mut c_void,
    reg_cookie: i64,
    process_notify_registered: bool,
    wfp: WfpHandles,
}

static DRIVER_STATE: AtomicPtr<DriverState> = AtomicPtr::new(null_mut());

static FLT_CONTEXTS: [FltContextRegistration; 3] = [
    FltContextRegistration {
        context_type: FLT_STREAMHANDLE_CONTEXT,
        flags: 0,
        _pad0: 0,
        context_cleanup_callback: Some(dir_enum::on_context_cleanup),
        size: size_of::<dir_enum::DirStreamHandleContext>(),
        pool_tag: POOL_TAG,
        _pad1: 0,
        context_allocate_callback: null(),
        context_free_callback: null(),
        reserved1: null(),
    },
    FltContextRegistration {
        context_type: FLT_STREAM_CONTEXT,
        flags: 0,
        _pad0: 0,
        context_cleanup_callback: Some(flt::on_stream_context_cleanup),
        size: size_of::<flt::DeltaStreamContext>(),
        pool_tag: POOL_TAG,
        _pad1: 0,
        context_allocate_callback: null(),
        context_free_callback: null(),
        reserved1: null(),
    },
    FltContextRegistration {
        context_type: FLT_CONTEXT_END,
        flags: 0,
        _pad0: 0,
        context_cleanup_callback: None,
        size: 0,
        pool_tag: 0,
        _pad1: 0,
        context_allocate_callback: null(),
        context_free_callback: null(),
        reserved1: null(),
    },
];

static FLT_OPERATIONS: [FltOperationRegistration; 11] = [
    FltOperationRegistration {
        major_function: IRP_MJ_CREATE,
        flags: 0,
        pre_operation: Some(flt::on_pre_create),
        post_operation: Some(flt::on_post_create),
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_CREATE_NAMED_PIPE,
        flags: 0,
        pre_operation: Some(flt::on_pre_create),
        post_operation: Some(flt::on_post_create),
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_CREATE_MAILSLOT,
        flags: 0,
        pre_operation: Some(flt::on_pre_create),
        post_operation: Some(flt::on_post_create),
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_CLEANUP,
        flags: 0,
        pre_operation: Some(flt::on_pre_cleanup),
        post_operation: Some(flt::on_post_cleanup),
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_SET_INFORMATION,
        flags: 0,
        pre_operation: Some(flt::on_pre_set_information),
        post_operation: Some(flt::on_post_set_information),
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_DIRECTORY_CONTROL,
        flags: 0,
        pre_operation: Some(dir_enum::on_pre_directory_control),
        post_operation: None,
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_FILE_SYSTEM_CONTROL,
        flags: 0,
        pre_operation: Some(flt::on_pre_fs_control),
        post_operation: None,
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_READ,
        flags: 0,
        pre_operation: Some(sparse::on_pre_read),
        post_operation: None,
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_WRITE,
        flags: 0,
        pre_operation: Some(sparse::on_pre_write),
        post_operation: Some(sparse::on_post_write),
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        flags: 0,
        pre_operation: Some(sparse::on_pre_acquire_section_sync),
        post_operation: None,
        reserved1: null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_OPERATION_END,
        flags: 0,
        pre_operation: None,
        post_operation: None,
        reserved1: null(),
    },
];

static FLT_REGISTRATION: FltRegistration = FltRegistration {
    size: size_of::<FltRegistration>() as u16,
    version: FLT_REGISTRATION_VERSION,
    flags: FLTFL_REGISTRATION_SUPPORT_NPFS_MSFS,
    context_registration: FLT_CONTEXTS.as_ptr().cast(),
    operation_registration: FLT_OPERATIONS.as_ptr(),
    filter_unload_callback: Some(filter_unload),
    instance_setup_callback: null(),
    instance_query_teardown_callback: null(),
    instance_teardown_start_callback: null(),
    instance_teardown_complete_callback: null(),
    generate_file_name_callback: null(),
    normalize_name_component_callback: null(),
    normalize_context_cleanup_callback: null(),
    transaction_notification_callback: null(),
    normalize_name_component_ex_callback: null(),
    section_notification_callback: null(),
};

pub const fn expected_abi_version() -> u32 {
    holt_abi::HOLT_ABI_VERSION
}

/// Kernel entrypoint invoked by `GsDriverEntry` at `PASSIVE_LEVEL`.
///
/// # Safety
/// Must only be called by the Windows kernel I/O manager with a valid
/// `DRIVER_OBJECT` pointer at `PASSIVE_LEVEL`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverEntry(
    driver_object: *mut c_void,
    _registry_path: *const c_void,
) -> NtStatus {
    if driver_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    // SAFETY: Running at PASSIVE_LEVEL; `ExAllocatePool2(POOL_FLAG_NON_PAGED)`
    // returns zeroed non-executable 16-byte-aligned memory or NULL.
    let raw = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, size_of::<DriverState>(), POOL_TAG) };
    if raw.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let state_ptr = raw.cast::<DriverState>();
    // SAFETY: `state_ptr` is uniquely owned, aligned, and resident.
    let st = unsafe { &mut *state_ptr };
    st.wfp = WfpHandles::empty();

    // 1. Register FltMgr minifilter.
    // SAFETY: PASSIVE_LEVEL with valid `DRIVER_OBJECT` and static `FLT_REGISTRATION`.
    let status =
        unsafe { FltRegisterFilter(driver_object, &FLT_REGISTRATION, &mut st.filter_handle) };
    if status < 0 {
        teardown_state(state_ptr);
        return status;
    }

    // 2. Open SYSTEM-only control port (`\HoltControlPort`).
    let status = port::create(st.filter_handle, &mut st.server_port);
    if status < 0 {
        teardown_state(state_ptr);
        return status;
    }

    // 3. Register process-tree lineage callback.
    let status = process::register();
    if status < 0 {
        teardown_state(state_ptr);
        return status;
    }
    st.process_notify_registered = true;

    // 4. Register outbound-only ObRegisterCallbacks handle guard.
    let status = ob_guard::register(&mut st.ob_handle);
    if status < 0 {
        teardown_state(state_ptr);
        return status;
    }

    // 5. Register CmRegisterCallbackEx registry virtualization.
    let status = reg::register(driver_object, &mut st.reg_cookie);
    if status < 0 {
        teardown_state(state_ptr);
        return status;
    }

    // 6. Register WFP ALE connect/listen callouts.
    let status = wfp::register(driver_object, &mut st.wfp);
    if status < 0 {
        teardown_state(state_ptr);
        return status;
    }

    DRIVER_STATE.store(state_ptr, Ordering::Release);

    // 6. Activate FltMgr callbacks.
    // SAFETY: PASSIVE_LEVEL with valid `filter_handle` and published state.
    let status = unsafe { FltStartFiltering(st.filter_handle) };
    if status < 0 {
        let taken = DRIVER_STATE.swap(null_mut(), Ordering::AcqRel);
        if !taken.is_null() {
            teardown_state(taken);
        }
        return status;
    }

    STATUS_SUCCESS
}

/// Reverse-order teardown guaranteeing zero dangling callbacks and zero pool leaks.
fn teardown_state(state_ptr: *mut DriverState) {
    // SAFETY: Caller has exclusive ownership of `state_ptr` at PASSIVE_LEVEL.
    let st = unsafe { &mut *state_ptr };

    wfp::unregister(&mut st.wfp);
    reg::unregister(st.reg_cookie);
    st.reg_cookie = 0;
    ob_guard::unregister(st.ob_handle);
    st.ob_handle = null_mut();
    if st.process_notify_registered {
        process::unregister();
        st.process_notify_registered = false;
    }
    port::close(st.server_port);
    st.server_port = null_mut();
    if !st.filter_handle.is_null() {
        // SAFETY: Running at PASSIVE_LEVEL; all dependent port/callbacks closed.
        unsafe { FltUnregisterFilter(st.filter_handle) };
        st.filter_handle = null_mut();
    }

    // Free all per-box policies and PID tables after every callback is unregistered.
    BOX_TABLE.clear_all();

    // SAFETY: `state_ptr` was allocated in `DriverEntry` with `POOL_TAG`.
    unsafe { ExFreePoolWithTag(state_ptr.cast(), POOL_TAG) };
}

/// Filter Manager unload callback invoked at `PASSIVE_LEVEL`.
///
/// # Safety
/// Must only be called by `FltMgr` at `PASSIVE_LEVEL` during driver unload.
unsafe extern "system" fn filter_unload(flags: u32) -> NtStatus {
    // Sparse bitmaps are in memory only: refuse an optional unload rather than
    // persist Delta files whose clean blocks never got copied from Base.
    if (flags & ffi::FLTFL_FILTER_UNLOAD_MANDATORY) == 0
        && BOX_TABLE.materialize_box_sparse(None).is_err()
    {
        return ffi::STATUS_FLT_DO_NOT_DETACH;
    }
    let state_ptr = DRIVER_STATE.swap(null_mut(), Ordering::AcqRel);
    if !state_ptr.is_null() {
        teardown_state(state_ptr);
    }
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: Unrecoverable kernel invariant violation; bugcheck immediately.
    unsafe { ffi::KeBugCheckEx(0x0000_00E2, POOL_TAG as usize, 0, 0, 0) }
}

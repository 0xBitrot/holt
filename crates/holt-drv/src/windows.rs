//! Minimal HVCI-compliant `FltMgr` skeleton driver for `x86_64` Windows 11.
//!
//! All struct layouts and WDK constants are verified against WDK `fltKernel.h`
//! by `crates/holt-drv/verify_abi.c` before linking `holt.sys`.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

/// Non-executable non-paged kernel pool allocator backing `alloc` in Ring 0.
///
/// Uses `ExAllocatePool2(POOL_FLAG_NON_PAGED, ..., POOL_TAG)` so every
/// allocation is non-executable, tagged with [`POOL_TAG`], and verified
/// zero-leak by Driver Verifier on unload.
pub struct KernelPoolAllocator;

// SAFETY: `alloc` returns either null or a non-overlapping, zeroed, non-paged
// pool block aligned to at least `layout.align()` (up to 16 bytes on x64
// Windows when size >= 16), and `dealloc` frees the exact matching allocation
// with the same `POOL_TAG`.
unsafe impl GlobalAlloc for KernelPoolAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        // Windows x64 `ExAllocatePool2` guarantees 16-byte alignment for
        // allocations of at least 16 bytes; reject higher alignment requests
        // fallibly instead of returning an under-aligned pointer.
        if layout.align() > 16 {
            return null_mut();
        }
        let alloc_size = layout.size().max(16);
        // SAFETY: Valid at IRQL <= DISPATCH_LEVEL; `POOL_FLAG_NON_PAGED` yields
        // resident, non-executable memory or NULL on OOM.
        let ptr = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, alloc_size, POOL_TAG) };
        ptr.cast::<u8>()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` was returned by `ExAllocatePool2` with `POOL_TAG` in
        // `alloc` and is freed at IRQL <= DISPATCH_LEVEL.
        unsafe { ExFreePoolWithTag(ptr.cast::<c_void>(), POOL_TAG) };
    }
}

#[cfg(not(test))]
#[global_allocator]
static KERNEL_ALLOCATOR: KernelPoolAllocator = KernelPoolAllocator;

/// Default test minifilter altitude in `FSFilter Virtualization` (`130000`..=`139999`).
pub const DEFAULT_ALTITUDE: &str = "135420";

/// Four-byte tagged pool identifier (`"Holt"`).
pub const POOL_TAG: u32 = u32::from_le_bytes(*b"Holt");

/// Non-executable non-paged pool flag (`POOL_FLAG_NON_PAGED` in `wdm.h`).
pub const POOL_FLAG_NON_PAGED: u64 = 0x0000_0000_0000_0040;

/// `FLT_REGISTRATION_VERSION_0203` (`fltKernel.h`).
pub const FLT_REGISTRATION_VERSION: u16 = 0x0203;

pub type NtStatus = i32;

pub const STATUS_SUCCESS: NtStatus = 0;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000Du32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: NtStatus = 0xC000_009Au32 as i32;

/// Subset of `FLT_REGISTRATION` matching `FLT_REGISTRATION_VERSION_0203` on x64.
#[repr(C)]
pub struct FltRegistration {
    pub size: u16,
    pub version: u16,
    pub flags: u32,
    pub context_registration: *const c_void,
    pub operation_registration: *const c_void,
    pub filter_unload_callback: Option<unsafe extern "system" fn(u32) -> NtStatus>,
    pub instance_setup_callback: *const c_void,
    pub instance_query_teardown_callback: *const c_void,
    pub instance_teardown_start_callback: *const c_void,
    pub instance_teardown_complete_callback: *const c_void,
    pub generate_file_name_callback: *const c_void,
    pub normalize_name_component_callback: *const c_void,
    pub normalize_context_cleanup_callback: *const c_void,
    pub transaction_notification_callback: *const c_void,
    pub normalize_name_component_ex_callback: *const c_void,
    pub section_notification_callback: *const c_void,
}

// SAFETY: `FltRegistration` holds immutable static metadata and function pointers
// read by `FltRegisterFilter` during driver initialization.
unsafe impl Sync for FltRegistration {}

const _: () = {
    assert!(size_of::<FltRegistration>() == 112);
    assert!(offset_of!(FltRegistration, size) == 0);
    assert!(offset_of!(FltRegistration, version) == 2);
    assert!(offset_of!(FltRegistration, flags) == 4);
    assert!(offset_of!(FltRegistration, filter_unload_callback) == 24);
    assert!(offset_of!(FltRegistration, section_notification_callback) == 104);
};

#[repr(C)]
struct DriverState {
    filter_handle: *mut c_void,
    abi_version: u32,
    _reserved: u32,
}

static DRIVER_STATE: AtomicPtr<DriverState> = AtomicPtr::new(null_mut());

static FLT_REGISTRATION: FltRegistration = FltRegistration {
    size: size_of::<FltRegistration>() as u16,
    version: FLT_REGISTRATION_VERSION,
    flags: 0,
    context_registration: null_mut(),
    operation_registration: null_mut(),
    filter_unload_callback: Some(filter_unload),
    instance_setup_callback: null_mut(),
    instance_query_teardown_callback: null_mut(),
    instance_teardown_start_callback: null_mut(),
    instance_teardown_complete_callback: null_mut(),
    generate_file_name_callback: null_mut(),
    normalize_name_component_callback: null_mut(),
    normalize_context_cleanup_callback: null_mut(),
    transaction_notification_callback: null_mut(),
    normalize_name_component_ex_callback: null_mut(),
    section_notification_callback: null_mut(),
};

unsafe extern "system" {
    fn ExAllocatePool2(flags: u64, number_of_bytes: usize, tag: u32) -> *mut c_void;
    fn ExFreePoolWithTag(p: *mut c_void, tag: u32);
    fn FltRegisterFilter(
        driver: *mut c_void,
        registration: *const FltRegistration,
        ret_filter: *mut *mut c_void,
    ) -> NtStatus;
    fn FltStartFiltering(filter: *mut c_void) -> NtStatus;
    fn FltUnregisterFilter(filter: *mut c_void);
    #[cfg(not(test))]
    fn KeBugCheckEx(
        bug_check_code: u32,
        param1: usize,
        param2: usize,
        param3: usize,
        param4: usize,
    ) -> !;
}

/// Returns the expected ABI version compiled into the driver.
pub const fn expected_abi_version() -> u32 {
    holt_abi::HOLT_ABI_VERSION
}

/// Kernel entrypoint invoked by `GsDriverEntry` at `PASSIVE_LEVEL`.
///
/// # Safety
/// Must only be called by the Windows kernel I/O manager with a valid
/// `DRIVER_OBJECT` pointer and `UNICODE_STRING` registry path at `PASSIVE_LEVEL`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverEntry(
    driver_object: *mut c_void,
    _registry_path: *const c_void,
) -> NtStatus {
    if driver_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    // SAFETY: Running at PASSIVE_LEVEL; `ExAllocatePool2` with
    // `POOL_FLAG_NON_PAGED` returns zeroed, non-executable, 16-byte-aligned
    // resident memory or NULL on allocation failure.
    let raw_state =
        unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, size_of::<DriverState>(), POOL_TAG) };
    if raw_state.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    let state_ptr = raw_state.cast::<DriverState>();
    let mut filter_handle: *mut c_void = null_mut();

    // SAFETY: Running at PASSIVE_LEVEL with a valid `DRIVER_OBJECT` from the
    // kernel, a static `'static` `FLT_REGISTRATION` matching version `0x0203`,
    // and a valid stack output pointer.
    let status = unsafe { FltRegisterFilter(driver_object, &FLT_REGISTRATION, &mut filter_handle) };
    if status < 0 {
        // SAFETY: `raw_state` was allocated above with `POOL_TAG` and has not
        // been published or freed.
        unsafe { ExFreePoolWithTag(raw_state, POOL_TAG) };
        return status;
    }

    // SAFETY: `state_ptr` is uniquely owned, non-null, aligned to at least 16
    // bytes by `ExAllocatePool2`, and backed by resident non-paged pool.
    unsafe {
        (*state_ptr).filter_handle = filter_handle;
        (*state_ptr).abi_version = holt_abi::HOLT_ABI_VERSION;
        (*state_ptr)._reserved = 0;
    }

    DRIVER_STATE.store(state_ptr, Ordering::Release);

    // SAFETY: Running at PASSIVE_LEVEL with a valid `PFLT_FILTER` registered
    // above and `DRIVER_STATE` published before callbacks can execute.
    let start_status = unsafe { FltStartFiltering(filter_handle) };
    if start_status < 0 {
        let taken = DRIVER_STATE.swap(null_mut(), Ordering::AcqRel);
        // SAFETY: Unregistering at PASSIVE_LEVEL reverses `FltRegisterFilter`.
        unsafe { FltUnregisterFilter(filter_handle) };
        if !taken.is_null() {
            // SAFETY: `taken` was uniquely swapped out of `DRIVER_STATE` and
            // originally allocated with `POOL_TAG`.
            unsafe { ExFreePoolWithTag(taken.cast(), POOL_TAG) };
        }
        return start_status;
    }

    STATUS_SUCCESS
}

/// Filter Manager unload callback invoked at `PASSIVE_LEVEL`.
///
/// # Safety
/// Must only be called by `FltMgr` at `PASSIVE_LEVEL` during driver unload.
unsafe extern "system" fn filter_unload(_flags: u32) -> NtStatus {
    let state_ptr = DRIVER_STATE.swap(null_mut(), Ordering::AcqRel);
    if !state_ptr.is_null() {
        // SAFETY: `state_ptr` was uniquely swapped out of `DRIVER_STATE` and
        // resides in non-paged pool allocated in `DriverEntry`.
        let filter_handle = unsafe { (*state_ptr).filter_handle };
        if !filter_handle.is_null() {
            // SAFETY: Running at PASSIVE_LEVEL during Filter Manager unload.
            unsafe { FltUnregisterFilter(filter_handle) };
        }
        // SAFETY: `filter_handle` is unregistered and no other references to
        // `state_ptr` remain; freeing with matching `POOL_TAG` leaves zero leaks.
        unsafe { ExFreePoolWithTag(state_ptr.cast(), POOL_TAG) };
    }
    STATUS_SUCCESS
}

/// MSVC linker symbol emitted when floating-point support is referenced.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: Unrecoverable kernel invariant violation; bugchecking immediately
    // prevents continuing with corrupted kernel state.
    unsafe { KeBugCheckEx(0x0000_00E2, POOL_TAG as usize, 0, 0, 0) }
}

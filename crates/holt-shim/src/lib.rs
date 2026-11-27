#![deny(unsafe_op_in_unsafe_fn)]

//! Opt-in installer-only Win32 compatibility shim (`holt-shim.dll`).
//!
//! Loaded exclusively during `holt install --shim` into suspended installer
//! processes; never injected during `holt run`. Patches the main executable's
//! Import Address Table for Service Control Manager APIs so legacy installers
//! can complete user-mode service registration steps without elevation while
//! unconditionally denying kernel and filesystem driver service registrations.

const SYNTHETIC_SCM_HANDLE: usize = 0x484F_4C54_0000_0001;
const SYNTHETIC_SVC_HANDLE: usize = 0x484F_4C54_0000_0002;
const SERVICE_KERNEL_DRIVER: u32 = 0x0000_0001;
const SERVICE_FILE_SYSTEM_DRIVER: u32 = 0x0000_0002;
const SERVICE_RECOGNIZER_DRIVER: u32 = 0x0000_0008;
const DRIVER_SERVICE_MASK: u32 =
    SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER | SERVICE_RECOGNIZER_DRIVER;

/// Returns `true` if `service_type` attempts to register a Ring 0 driver.
pub const fn is_driver_service_type(service_type: u32) -> bool {
    (service_type & DRIVER_SERVICE_MASK) != 0
}

/// Returns `true` if `handle` is one of our synthetic SCM/service handles.
pub const fn is_synthetic_handle(handle: usize) -> bool {
    handle == SYNTHETIC_SCM_HANDLE || handle == SYNTHETIC_SVC_HANDLE
}

/// Returns `true` if an imported DLL name hosts Windows SCM entrypoints.
pub fn is_scm_import_dll(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "advapi32.dll"
        || lower == "sechost.dll"
        || lower.starts_with("api-ms-win-service-management-")
        || lower.starts_with("api-ms-win-service-winsvc-")
}

#[cfg(windows)]
mod win {
    use core::ffi::{CStr, c_char, c_void};
    use core::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, SetLastError};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};

    use super::{
        SYNTHETIC_SCM_HANDLE, SYNTHETIC_SVC_HANDLE, is_driver_service_type, is_scm_import_dll,
    };

    const DLL_PROCESS_ATTACH: u32 = 1;
    const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
    const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
    const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
    const IMAGE_ORDINAL_FLAG64: u64 = 1u64 << 63;

    #[repr(C)]
    struct ImageDosHeader {
        e_magic: u16,
        _pad: [u8; 58],
        e_lfanew: i32,
    }

    #[repr(C)]
    struct ImageDataDirectory {
        virtual_address: u32,
        size: u32,
    }

    #[repr(C)]
    struct ImageOptionalHeader64 {
        magic: u16,
        _pad: [u8; 110],
        data_directory: [ImageDataDirectory; 16],
    }

    #[repr(C)]
    struct ImageNtHeaders64 {
        signature: u32,
        _file_header: [u8; 20],
        optional_header: ImageOptionalHeader64,
    }

    #[repr(C)]
    struct ImageImportDescriptor {
        original_first_thunk: u32,
        time_date_stamp: u32,
        forwarder_chain: u32,
        name: u32,
        first_thunk: u32,
    }

    /// DLL entrypoint invoked by the Windows loader when `holt-shim.dll` attaches.
    ///
    /// # Safety
    /// Invoked by the OS loader with valid module handle and reason code.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn DllMain(
        _module: *mut c_void,
        reason: u32,
        _reserved: *mut c_void,
    ) -> i32 {
        if reason == DLL_PROCESS_ATTACH {
            // SAFETY: Patches the main executable's IAT inside the current process.
            unsafe { patch_main_module_iat() };
        }
        1
    }

    unsafe extern "system" fn stub_open_sc_manager_w(
        _machine: *const u16,
        _database: *const u16,
        _access: u32,
    ) -> *mut c_void {
        SYNTHETIC_SCM_HANDLE as *mut c_void
    }

    unsafe extern "system" fn stub_open_sc_manager_a(
        _machine: *const u8,
        _database: *const u8,
        _access: u32,
    ) -> *mut c_void {
        SYNTHETIC_SCM_HANDLE as *mut c_void
    }

    unsafe extern "system" fn stub_create_service_w(
        _scm: *mut c_void,
        _name: *const u16,
        _display: *const u16,
        _access: u32,
        service_type: u32,
        _start_type: u32,
        _error_ctrl: u32,
        _binary_path: *const u16,
        _load_order: *const u16,
        _tag_id: *mut u32,
        _deps: *const u16,
        _start_name: *const u16,
        _password: *const u16,
    ) -> *mut c_void {
        if is_driver_service_type(service_type) {
            // SAFETY: Thread-local Win32 error code.
            unsafe { SetLastError(ERROR_ACCESS_DENIED) };
            return null_mut();
        }
        SYNTHETIC_SVC_HANDLE as *mut c_void
    }

    unsafe extern "system" fn stub_create_service_a(
        _scm: *mut c_void,
        _name: *const u8,
        _display: *const u8,
        _access: u32,
        service_type: u32,
        _start_type: u32,
        _error_ctrl: u32,
        _binary_path: *const u8,
        _load_order: *const u8,
        _tag_id: *mut u32,
        _deps: *const u8,
        _start_name: *const u8,
        _password: *const u8,
    ) -> *mut c_void {
        if is_driver_service_type(service_type) {
            // SAFETY: Thread-local Win32 error code.
            unsafe { SetLastError(ERROR_ACCESS_DENIED) };
            return null_mut();
        }
        SYNTHETIC_SVC_HANDLE as *mut c_void
    }

    unsafe extern "system" fn stub_open_service(
        _scm: *mut c_void,
        _name: *const c_void,
        _access: u32,
    ) -> *mut c_void {
        SYNTHETIC_SVC_HANDLE as *mut c_void
    }

    unsafe extern "system" fn stub_start_service(
        _svc: *mut c_void,
        _num_args: u32,
        _args: *const *const c_void,
    ) -> i32 {
        1
    }

    unsafe extern "system" fn stub_close_or_delete_service(_handle: *mut c_void) -> i32 {
        1
    }

    fn replacement_for(fn_name: &str) -> Option<usize> {
        match fn_name {
            "OpenSCManagerW" => Some(stub_open_sc_manager_w as *const () as usize),
            "OpenSCManagerA" => Some(stub_open_sc_manager_a as *const () as usize),
            "CreateServiceW" => Some(stub_create_service_w as *const () as usize),
            "CreateServiceA" => Some(stub_create_service_a as *const () as usize),
            "OpenServiceW" | "OpenServiceA" => Some(stub_open_service as *const () as usize),
            "StartServiceW" | "StartServiceA" => Some(stub_start_service as *const () as usize),
            "CloseServiceHandle" | "DeleteService" => {
                Some(stub_close_or_delete_service as *const () as usize)
            }
            _ => None,
        }
    }

    /// Walks the main executable PE64 import directory and replaces SCM IAT slots.
    ///
    /// # Safety
    /// Must run inside the target process with a valid mapped PE64 main module.
    unsafe fn patch_main_module_iat() {
        // SAFETY: `GetModuleHandleW(null)` returns the base address of the main executable.
        let base = unsafe { GetModuleHandleW(core::ptr::null()) } as usize;
        if base == 0 {
            return;
        }
        // SAFETY: Main module base starts with `IMAGE_DOS_HEADER`.
        let dos = unsafe { &*(base as *const ImageDosHeader) };
        if dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 {
            return;
        }
        // SAFETY: `e_lfanew` points to the mapped `IMAGE_NT_HEADERS64`.
        let nt = unsafe { &*((base + dos.e_lfanew as usize) as *const ImageNtHeaders64) };
        if nt.signature != IMAGE_NT_SIGNATURE || nt.optional_header.magic != 0x020B {
            return;
        }
        let imp_dir = &nt.optional_header.data_directory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if imp_dir.virtual_address == 0 || imp_dir.size == 0 {
            return;
        }

        let mut desc = (base + imp_dir.virtual_address as usize) as *const ImageImportDescriptor;
        loop {
            // SAFETY: Import descriptor table is terminated by an all-zero entry.
            let d = unsafe { &*desc };
            if d.name == 0 || d.first_thunk == 0 {
                break;
            }
            // SAFETY: `d.name` is an RVA to a NUL-terminated ASCII DLL name.
            let dll_cstr = unsafe { CStr::from_ptr((base + d.name as usize) as *const c_char) };
            if let Ok(dll_name) = dll_cstr.to_str()
                && is_scm_import_dll(dll_name)
                && d.original_first_thunk != 0
            {
                // SAFETY: Both thunk arrays live in the mapped PE image.
                unsafe {
                    patch_thunk_table(
                        base,
                        (base + d.original_first_thunk as usize) as *const u64,
                        (base + d.first_thunk as usize) as *mut usize,
                    );
                }
            }
            // SAFETY: Advance to the next import descriptor before the zero sentinel.
            desc = unsafe { desc.add(1) };
        }
    }

    unsafe fn patch_thunk_table(base: usize, mut orig: *const u64, mut iat: *mut usize) {
        loop {
            // SAFETY: OriginalFirstThunk and FirstThunk arrays are zero-terminated.
            let entry = unsafe { *orig };
            if entry == 0 {
                break;
            }
            if (entry & IMAGE_ORDINAL_FLAG64) == 0 {
                // `IMAGE_IMPORT_BY_NAME` layout: u16 Hint followed by ASCII Name[].
                let name_ptr = (base + (entry as usize) + 2) as *const c_char;
                // SAFETY: Valid NUL-terminated import name inside PE image.
                let cstr = unsafe { CStr::from_ptr(name_ptr) };
                if let Ok(fn_name) = cstr.to_str()
                    && let Some(target_addr) = replacement_for(fn_name)
                {
                    let mut old_prot = 0u32;
                    // SAFETY: Temporarily marks the single 8-byte IAT slot RW, writes the
                    // replacement function pointer, and restores the original page protection.
                    if unsafe {
                        VirtualProtect(
                            iat.cast::<c_void>(),
                            core::mem::size_of::<usize>(),
                            PAGE_READWRITE,
                            &mut old_prot,
                        )
                    } != 0
                    {
                        unsafe {
                            *iat = target_addr;
                            let mut ignored = 0u32;
                            let _ = VirtualProtect(
                                iat.cast::<c_void>(),
                                core::mem::size_of::<usize>(),
                                old_prot,
                                &mut ignored,
                            );
                        }
                    }
                }
            }
            // SAFETY: Advance both parallel zero-terminated thunk tables.
            unsafe {
                orig = orig.add(1);
                iat = iat.add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_driver_service_types_and_allows_user_services() {
        assert!(is_driver_service_type(0x01));
        assert!(is_driver_service_type(0x02));
        assert!(is_driver_service_type(0x08));
        assert!(!is_driver_service_type(0x10)); // SERVICE_WIN32_OWN_PROCESS
        assert!(!is_driver_service_type(0x20)); // SERVICE_WIN32_SHARE_PROCESS
    }

    #[test]
    fn recognizes_scm_import_dlls_and_synthetic_handles() {
        assert!(is_scm_import_dll("ADVAPI32.dll"));
        assert!(is_scm_import_dll(
            "api-ms-win-service-management-l1-1-0.dll"
        ));
        assert!(!is_scm_import_dll("ntdll.dll"));
        assert!(!is_scm_import_dll("kernel32.dll"));
        assert!(is_synthetic_handle(SYNTHETIC_SCM_HANDLE));
        assert!(is_synthetic_handle(SYNTHETIC_SVC_HANDLE));
        assert!(!is_synthetic_handle(0));
    }
}

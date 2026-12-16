//! Installer-only Win32 API hooks for `holt-shim`:
//! - Fake-Admin queries (`CheckTokenMembership`, `GetTokenInformation`) so
//!   admin-manifest installers run inside Holt's Low-IL sandbox without ever
//!   receiving real administrator privileges.
//! - `ShellExecuteExW/A` `"runas"` downgrade to `"open"` so self-elevation
//!   attempts remain confined inside the same Low-IL sandbox instead of failing
//!   with `ERROR_ACCESS_DENIED (5)`.
//! - `CreateProcessInternalW` child-process shim propagation (e.g., Inno Setup
//!   `SetupLdr` -> `setup.tmp` -> 64-bit unpackers like `cls-magic2_x64.exe`),
//!   matching child bitness across 32->32, 64->64, 64->32, and 32->64.
//! - Named-object `Global\` -> `Local\` namespace rewriting (FileMapping, Event,
//!   Mutex, Semaphore) so Low-IL multi-process unpackers without
//!   `SeCreateGlobalPrivilege` share IPC inside the session namespace instead of
//!   failing with `ERROR_ACCESS_DENIED (5)`.
//! - Opt-in Service Control Manager IAT stubbing (`HOLT_SHIM_SCM=1`), still
//!   unconditionally denying kernel/filesystem driver service registrations.

use core::ffi::{CStr, c_char, c_void};
use core::mem::size_of;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, GetLastError, HANDLE, HMODULE,
    SetLastError,
};
#[cfg(target_arch = "x86")]
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN, GetModuleHandleExW,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualProtect,
};
#[cfg(target_arch = "x86")]
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, InitializeProcThreadAttributeList, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, IsWow64Process, PROCESS_INFORMATION, ResumeThread,
};
use windows_sys::Win32::UI::Shell::{SHELLEXECUTEINFOA, SHELLEXECUTEINFOW};

use crate::detour::install_detour;
#[cfg(target_arch = "x86_64")]
use crate::parse_two_decimal_handles_wide;
use crate::{
    SYNTHETIC_SCM_HANDLE, SYNTHETIC_SVC_HANDLE, is_administrators_sid_bytes,
    is_driver_service_type, is_runas_verb_ansi, is_runas_verb_wide, is_scm_import_dll,
    rewrite_global_to_local_wide,
};

#[cfg(target_arch = "x86")]
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;
const LDR_DLL_NOTIFICATION_REASON_LOADED: u32 = 1;

const TOKEN_ELEVATION_TYPE_CLASS: u32 = 18;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const TOKEN_ELEVATION_TYPE_FULL: u32 = 2;

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMAGE_ORDINAL_FLAG_USIZE: usize = 1usize << (usize::BITS - 1);

static OUR_MODULE: AtomicUsize = AtomicUsize::new(0);
static SCM_STUB_ENABLED: AtomicBool = AtomicBool::new(false);
static DLL_NOTIFY_COOKIE: AtomicUsize = AtomicUsize::new(0);

static ORIG_CHECK_TOKEN_MEMBERSHIP: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_TOKEN_INFORMATION: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_PROCESS_INTERNAL_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_DIRECTORY_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_DIRECTORY_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_FILE_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_SHELL_EXECUTE_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_SHELL_EXECUTE_EX_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_FILE_MAPPING_NUMA_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_FILE_MAPPING_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_EVENT_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_EVENT_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_MUTEX_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_MUTEX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_SEMAPHORE_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_SEMAPHORE_W: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
#[derive(Clone, Copy)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

type CreateDirectoryWFn = unsafe extern "system" fn(*const u16, *const SecurityAttributes) -> i32;
type CreateDirectoryAFn = unsafe extern "system" fn(*const u8, *const SecurityAttributes) -> i32;
type CreateFileWFn = unsafe extern "system" fn(
    *const u16,
    u32,
    u32,
    *const SecurityAttributes,
    u32,
    u32,
    HANDLE,
) -> HANDLE;
type CreateFileMappingNumaWFn = unsafe extern "system" fn(
    HANDLE,
    *const SecurityAttributes,
    u32,
    u32,
    u32,
    *const u16,
    u32,
) -> HANDLE;
type OpenNamedObjectWFn = unsafe extern "system" fn(u32, i32, *const u16) -> HANDLE;
type CreateEventOrMutexExWFn =
    unsafe extern "system" fn(*const SecurityAttributes, *const u16, u32, u32) -> HANDLE;
type CreateSemaphoreExWFn =
    unsafe extern "system" fn(*const SecurityAttributes, i32, i32, *const u16, u32, u32) -> HANDLE;

const OPEN_VERB_W: [u16; 5] = [b'o' as u16, b'p' as u16, b'e' as u16, b'n' as u16, 0];
const OPEN_VERB_A: [u8; 5] = *b"open\0";

type CheckTokenMembershipFn = unsafe extern "system" fn(HANDLE, *const c_void, *mut i32) -> i32;
type GetTokenInformationFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
type ShellExecuteExWFn = unsafe extern "system" fn(*mut SHELLEXECUTEINFOW) -> i32;
type ShellExecuteExAFn = unsafe extern "system" fn(*mut SHELLEXECUTEINFOA) -> i32;
type CreateProcessInternalWFn = unsafe extern "system" fn(
    HANDLE,
    *const u16,
    *mut u16,
    *const c_void,
    *const c_void,
    i32,
    u32,
    *const c_void,
    *const u16,
    *const c_void,
    *mut PROCESS_INFORMATION,
    *mut HANDLE,
) -> i32;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct LdrDllLoadedNotificationData {
    flags: u32,
    full_dll_name: *const UnicodeString,
    base_dll_name: *const UnicodeString,
    dll_base: *mut c_void,
    size_of_image: u32,
}

type LdrDllNotificationCallback =
    unsafe extern "system" fn(u32, *const LdrDllLoadedNotificationData, *mut c_void);
type LdrRegisterDllNotificationFn = unsafe extern "system" fn(
    u32,
    LdrDllNotificationCallback,
    *mut c_void,
    *mut *mut c_void,
) -> i32;
type LdrUnregisterDllNotificationFn = unsafe extern "system" fn(*mut c_void) -> i32;

/// DLL entrypoint invoked by the Windows loader when `holt_shim*.dll` attaches.
///
/// # Safety
/// Invoked by the OS loader with valid module handle and reason code.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    module: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        OUR_MODULE.store(module as usize, Ordering::Release);
        SCM_STUB_ENABLED.store(env_flag_enabled(), Ordering::Release);
        // SAFETY: Runs inside target installer process during attach; never loads new DLLs.
        unsafe {
            install_core_hooks();
            register_dll_notification();
            if SCM_STUB_ENABLED.load(Ordering::Acquire) {
                patch_main_module_iat();
            }
        }
    } else if reason == DLL_PROCESS_DETACH {
        let cookie = DLL_NOTIFY_COOKIE.swap(0, Ordering::AcqRel);
        if cookie != 0 {
            // SAFETY: Unregisters our DLL load notification callback on clean unload.
            unsafe { unregister_dll_notification(cookie as *mut c_void) };
        }
    }
    1
}

fn env_flag_enabled() -> bool {
    const NAME: [u16; 14] = [
        b'H' as u16,
        b'O' as u16,
        b'L' as u16,
        b'T' as u16,
        b'_' as u16,
        b'S' as u16,
        b'H' as u16,
        b'I' as u16,
        b'M' as u16,
        b'_' as u16,
        b'S' as u16,
        b'C' as u16,
        b'M' as u16,
        0,
    ];
    let mut buf = [0u16; 8];
    // SAFETY: Stack-allocated NUL-terminated env var name and output buffer.
    let n = unsafe { GetEnvironmentVariableW(NAME.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    n == 1 && buf[0] == b'1' as u16
}

fn utf16_ascii_eq_ignore_case(slice: &[u16], ascii: &[u8]) -> bool {
    if slice.len() != ascii.len() {
        return false;
    }
    slice
        .iter()
        .zip(ascii.iter())
        .all(|(&u, &b)| u <= 0x7F && (u as u8).eq_ignore_ascii_case(&b))
}

unsafe fn install_export_hook(
    module: HMODULE,
    export_name: *const u8,
    hook_fn: usize,
    orig_slot: &AtomicUsize,
) {
    if module.is_null() || orig_slot.load(Ordering::Acquire) != 0 {
        return;
    }
    // SAFETY: Valid loaded module handle and NUL-terminated ASCII export name.
    let Some(proc_fn) = (unsafe { GetProcAddress(module, export_name) }) else {
        return;
    };
    let target = proc_fn as usize as *mut u8;
    // SAFETY: Valid export entry point inside loaded system DLL.
    if let Some(tramp) = unsafe { install_detour(target, hook_fn) } {
        orig_slot.store(tramp, Ordering::Release);
    }
}

unsafe fn install_core_hooks() {
    const KERNELBASE_W: [u16; 15] = [
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'b' as u16,
        b'a' as u16,
        b's' as u16,
        b'e' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const SHELL32_W: [u16; 12] = [
        b's' as u16,
        b'h' as u16,
        b'e' as u16,
        b'l' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    // SAFETY: `GetModuleHandleW` never loads DLLs (safe under loader lock).
    let kb = unsafe { GetModuleHandleW(KERNELBASE_W.as_ptr()) };
    if !kb.is_null() {
        unsafe {
            install_export_hook(
                kb,
                c"CheckTokenMembership".as_ptr().cast::<u8>(),
                hook_check_token_membership as *const () as usize,
                &ORIG_CHECK_TOKEN_MEMBERSHIP,
            );
            install_export_hook(
                kb,
                c"GetTokenInformation".as_ptr().cast::<u8>(),
                hook_get_token_information as *const () as usize,
                &ORIG_GET_TOKEN_INFORMATION,
            );
            install_export_hook(
                kb,
                c"CreateProcessInternalW".as_ptr().cast::<u8>(),
                hook_create_process_internal_w as *const () as usize,
                &ORIG_CREATE_PROCESS_INTERNAL_W,
            );
            install_export_hook(
                kb,
                c"CreateDirectoryW".as_ptr().cast::<u8>(),
                hook_create_directory_w as *const () as usize,
                &ORIG_CREATE_DIRECTORY_W,
            );
            install_export_hook(
                kb,
                c"CreateDirectoryA".as_ptr().cast::<u8>(),
                hook_create_directory_a as *const () as usize,
                &ORIG_CREATE_DIRECTORY_A,
            );
            install_export_hook(
                kb,
                c"CreateFileW".as_ptr().cast::<u8>(),
                hook_create_file_w as *const () as usize,
                &ORIG_CREATE_FILE_W,
            );
            install_export_hook(
                kb,
                c"CreateFileMappingNumaW".as_ptr().cast::<u8>(),
                hook_create_file_mapping_numa_w as *const () as usize,
                &ORIG_CREATE_FILE_MAPPING_NUMA_W,
            );
            install_export_hook(
                kb,
                c"OpenFileMappingW".as_ptr().cast::<u8>(),
                hook_open_file_mapping_w as *const () as usize,
                &ORIG_OPEN_FILE_MAPPING_W,
            );
            install_export_hook(
                kb,
                c"CreateEventExW".as_ptr().cast::<u8>(),
                hook_create_event_ex_w as *const () as usize,
                &ORIG_CREATE_EVENT_EX_W,
            );
            install_export_hook(
                kb,
                c"OpenEventW".as_ptr().cast::<u8>(),
                hook_open_event_w as *const () as usize,
                &ORIG_OPEN_EVENT_W,
            );
            install_export_hook(
                kb,
                c"CreateMutexExW".as_ptr().cast::<u8>(),
                hook_create_mutex_ex_w as *const () as usize,
                &ORIG_CREATE_MUTEX_EX_W,
            );
            install_export_hook(
                kb,
                c"OpenMutexW".as_ptr().cast::<u8>(),
                hook_open_mutex_w as *const () as usize,
                &ORIG_OPEN_MUTEX_W,
            );
            install_export_hook(
                kb,
                c"CreateSemaphoreExW".as_ptr().cast::<u8>(),
                hook_create_semaphore_ex_w as *const () as usize,
                &ORIG_CREATE_SEMAPHORE_EX_W,
            );
            install_export_hook(
                kb,
                c"OpenSemaphoreW".as_ptr().cast::<u8>(),
                hook_open_semaphore_w as *const () as usize,
                &ORIG_OPEN_SEMAPHORE_W,
            );
        }
    }

    let sh = unsafe { GetModuleHandleW(SHELL32_W.as_ptr()) };
    if !sh.is_null() {
        unsafe { install_shell32_hooks(sh) };
    }
}

unsafe fn install_shell32_hooks(shell32: HMODULE) {
    unsafe {
        install_export_hook(
            shell32,
            c"ShellExecuteExW".as_ptr().cast::<u8>(),
            hook_shell_execute_ex_w as *const () as usize,
            &ORIG_SHELL_EXECUTE_EX_W,
        );
        install_export_hook(
            shell32,
            c"ShellExecuteExA".as_ptr().cast::<u8>(),
            hook_shell_execute_ex_a as *const () as usize,
            &ORIG_SHELL_EXECUTE_EX_A,
        );
    }
}

unsafe extern "system" fn on_dll_notification(
    reason: u32,
    data: *const LdrDllLoadedNotificationData,
    _context: *mut c_void,
) {
    if reason != LDR_DLL_NOTIFICATION_REASON_LOADED || data.is_null() {
        return;
    }
    // SAFETY: Valid `LDR_DLL_LOADED_NOTIFICATION_DATA` for `REASON_LOADED`.
    let loaded = unsafe { &*data };
    if loaded.base_dll_name.is_null() || loaded.dll_base.is_null() {
        return;
    }
    let name_us = unsafe { &*loaded.base_dll_name };
    if name_us.buffer.is_null() || name_us.length < 2 {
        return;
    }
    let slice =
        unsafe { core::slice::from_raw_parts(name_us.buffer, (name_us.length / 2) as usize) };
    if utf16_ascii_eq_ignore_case(slice, b"shell32.dll") {
        // SAFETY: `loaded.dll_base` is the newly mapped `shell32.dll` `HMODULE`.
        unsafe { install_shell32_hooks(loaded.dll_base) };
    } else if utf16_ascii_eq_ignore_case(slice, b"kernelbase.dll") {
        // SAFETY: Ensures kernelbase hooks are installed if attached ultra-early.
        unsafe { install_core_hooks() };
    }
}

unsafe fn register_dll_notification() {
    const NTDLL_W: [u16; 10] = [
        b'n' as u16,
        b't' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let ntdll = unsafe { GetModuleHandleW(NTDLL_W.as_ptr()) };
    if ntdll.is_null() {
        return;
    }
    let Some(p) =
        (unsafe { GetProcAddress(ntdll, c"LdrRegisterDllNotification".as_ptr().cast::<u8>()) })
    else {
        return;
    };
    let register_fn: LdrRegisterDllNotificationFn = unsafe { core::mem::transmute(p) };
    let mut cookie: *mut c_void = null_mut();
    if unsafe { register_fn(0, on_dll_notification, null_mut(), &mut cookie) } == 0
        && !cookie.is_null()
    {
        DLL_NOTIFY_COOKIE.store(cookie as usize, Ordering::Release);
    }
}

unsafe fn unregister_dll_notification(cookie: *mut c_void) {
    const NTDLL_W: [u16; 10] = [
        b'n' as u16,
        b't' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let ntdll = unsafe { GetModuleHandleW(NTDLL_W.as_ptr()) };
    if ntdll.is_null() {
        return;
    }
    if let Some(p) =
        unsafe { GetProcAddress(ntdll, c"LdrUnregisterDllNotification".as_ptr().cast::<u8>()) }
    {
        let unregister_fn: LdrUnregisterDllNotificationFn = unsafe { core::mem::transmute(p) };
        unsafe {
            let _ = unregister_fn(cookie);
        }
    }
}

unsafe extern "system" fn hook_check_token_membership(
    token: HANDLE,
    sid_to_check: *const c_void,
    is_member: *mut i32,
) -> i32 {
    if !sid_to_check.is_null() && !is_member.is_null() {
        // SAFETY: Every valid Windows SID is at least 8 bytes; when `revision == 1`
        // and `sub_authority_count == 2`, it is exactly 16 bytes.
        let hdr = unsafe { core::slice::from_raw_parts(sid_to_check.cast::<u8>(), 2) };
        if hdr[0] == 1 && hdr[1] == 2 {
            let sid_bytes = unsafe { core::slice::from_raw_parts(sid_to_check.cast::<u8>(), 16) };
            if is_administrators_sid_bytes(sid_bytes) {
                unsafe { *is_member = 1 };
                return 1;
            }
        }
    }
    let orig = ORIG_CHECK_TOKEN_MEMBERSHIP.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: CheckTokenMembershipFn = unsafe { core::mem::transmute(orig) };
    unsafe { f(token, sid_to_check, is_member) }
}

unsafe extern "system" fn hook_get_token_information(
    token: HANDLE,
    info_class: u32,
    info_buf: *mut c_void,
    info_len: u32,
    ret_len: *mut u32,
) -> i32 {
    if !info_buf.is_null() && info_len >= 4 {
        if info_class == TOKEN_ELEVATION_CLASS {
            unsafe {
                *(info_buf.cast::<u32>()) = 1;
                if !ret_len.is_null() {
                    *ret_len = 4;
                }
            }
            return 1;
        }
        if info_class == TOKEN_ELEVATION_TYPE_CLASS {
            unsafe {
                *(info_buf.cast::<u32>()) = TOKEN_ELEVATION_TYPE_FULL;
                if !ret_len.is_null() {
                    *ret_len = 4;
                }
            }
            return 1;
        }
    }
    let orig = ORIG_GET_TOKEN_INFORMATION.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: GetTokenInformationFn = unsafe { core::mem::transmute(orig) };
    unsafe { f(token, info_class, info_buf, info_len, ret_len) }
}

unsafe extern "system" fn hook_shell_execute_ex_w(sei: *mut SHELLEXECUTEINFOW) -> i32 {
    let orig = ORIG_SHELL_EXECUTE_EX_W.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: ShellExecuteExWFn = unsafe { core::mem::transmute(orig) };
    if !sei.is_null() {
        let orig_verb = unsafe { (*sei).lpVerb };
        if !orig_verb.is_null() && unsafe { wide_ptr_is_runas(orig_verb) } {
            let mut copy = unsafe { *sei };
            copy.lpVerb = OPEN_VERB_W.as_ptr();
            let ok = unsafe { f(&mut copy) };
            let err = unsafe { GetLastError() };
            copy.lpVerb = orig_verb;
            unsafe {
                *sei = copy;
                SetLastError(err);
            }
            return ok;
        }
    }
    unsafe { f(sei) }
}

unsafe extern "system" fn hook_shell_execute_ex_a(sei: *mut SHELLEXECUTEINFOA) -> i32 {
    let orig = ORIG_SHELL_EXECUTE_EX_A.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: ShellExecuteExAFn = unsafe { core::mem::transmute(orig) };
    if !sei.is_null() {
        let orig_verb = unsafe { (*sei).lpVerb };
        if !orig_verb.is_null() && unsafe { ansi_ptr_is_runas(orig_verb) } {
            let mut copy = unsafe { *sei };
            copy.lpVerb = OPEN_VERB_A.as_ptr();
            let ok = unsafe { f(&mut copy) };
            let err = unsafe { GetLastError() };
            copy.lpVerb = orig_verb;
            unsafe {
                *sei = copy;
                SetLastError(err);
            }
            return ok;
        }
    }
    unsafe { f(sei) }
}

unsafe fn wide_ptr_is_runas(ptr: *const u16) -> bool {
    let mut len = 0usize;
    while len < 16 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    is_runas_verb_wide(unsafe { core::slice::from_raw_parts(ptr, len) })
}

unsafe fn ansi_ptr_is_runas(ptr: *const u8) -> bool {
    let mut len = 0usize;
    while len < 16 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    is_runas_verb_ansi(unsafe { core::slice::from_raw_parts(ptr, len) })
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_create_process_internal_w(
    h_user_token: HANDLE,
    application_name: *const u16,
    command_line: *mut u16,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *const c_void,
    current_directory: *const u16,
    startup_info: *const c_void,
    process_info: *mut PROCESS_INFORMATION,
    restricted_user_token: *mut HANDLE,
) -> i32 {
    let orig = ORIG_CREATE_PROCESS_INTERNAL_W.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: CreateProcessInternalWFn = unsafe { core::mem::transmute(orig) };
    let caller_suspended = (creation_flags & CREATE_SUSPENDED) != 0;
    let ok = unsafe {
        f(
            h_user_token,
            application_name,
            command_line,
            process_attributes,
            thread_attributes,
            inherit_handles,
            creation_flags | CREATE_SUSPENDED,
            environment,
            current_directory,
            startup_info,
            process_info,
            restricted_user_token,
        )
    };
    if ok != 0 && !process_info.is_null() {
        let last_err = unsafe { GetLastError() };
        let pi = unsafe { *process_info };
        if !pi.hProcess.is_null() && !pi.hThread.is_null() {
            // SAFETY: Child process was created suspended with valid handles.
            unsafe { inject_child_shim(pi.hProcess, pi.hThread) };
            if !caller_suspended {
                unsafe {
                    let _ = ResumeThread(pi.hThread);
                }
            }
        }
        unsafe { SetLastError(last_err) };
    }
    ok
}

/// Strips explicit `lpSecurityDescriptor` from `SECURITY_ATTRIBUTES` during
/// `holt install` so Fake-Admin installers (such as Inno Setup 6.4+ `SafeTempDir`)
/// cannot lock their own Low-IL non-admin token out of temp/install directories
/// they just created with an `Administrators`-only DACL.
unsafe extern "system" fn hook_create_directory_w(
    path: *const u16,
    sa: *const SecurityAttributes,
) -> i32 {
    let orig = ORIG_CREATE_DIRECTORY_W.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: CreateDirectoryWFn = unsafe { core::mem::transmute(orig) };
    if !sa.is_null() && unsafe { !(*sa).lp_security_descriptor.is_null() } {
        let mut stripped = unsafe { *sa };
        stripped.lp_security_descriptor = null_mut();
        return unsafe { f(path, &stripped) };
    }
    unsafe { f(path, sa) }
}

unsafe extern "system" fn hook_create_directory_a(
    path: *const u8,
    sa: *const SecurityAttributes,
) -> i32 {
    let orig = ORIG_CREATE_DIRECTORY_A.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: CreateDirectoryAFn = unsafe { core::mem::transmute(orig) };
    if !sa.is_null() && unsafe { !(*sa).lp_security_descriptor.is_null() } {
        let mut stripped = unsafe { *sa };
        stripped.lp_security_descriptor = null_mut();
        return unsafe { f(path, &stripped) };
    }
    unsafe { f(path, sa) }
}

unsafe extern "system" fn hook_create_file_w(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    sa: *const SecurityAttributes,
    creation_disposition: u32,
    flags_and_attributes: u32,
    template_file: HANDLE,
) -> HANDLE {
    let orig = ORIG_CREATE_FILE_W.load(Ordering::Acquire);
    if orig == 0 {
        return (-1isize) as HANDLE;
    }
    let f: CreateFileWFn = unsafe { core::mem::transmute(orig) };
    if !sa.is_null() && unsafe { !(*sa).lp_security_descriptor.is_null() } {
        let mut stripped = unsafe { *sa };
        stripped.lp_security_descriptor = null_mut();
        return unsafe {
            f(
                file_name,
                desired_access,
                share_mode,
                &stripped,
                creation_disposition,
                flags_and_attributes,
                template_file,
            )
        };
    }
    unsafe {
        f(
            file_name,
            desired_access,
            share_mode,
            sa,
            creation_disposition,
            flags_and_attributes,
            template_file,
        )
    }
}

unsafe fn maybe_rewrite_global_name(ptr: *const u16) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 1024 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    if len == 0 || len == 1024 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    rewrite_global_to_local_wide(slice)
}

unsafe fn strip_sa(
    sa: *const SecurityAttributes,
    stripped: &mut SecurityAttributes,
) -> *const SecurityAttributes {
    if !sa.is_null() && unsafe { !(*sa).lp_security_descriptor.is_null() } {
        *stripped = unsafe { *sa };
        stripped.lp_security_descriptor = null_mut();
        stripped as *const SecurityAttributes
    } else {
        sa
    }
}

unsafe extern "system" fn hook_create_file_mapping_numa_w(
    file: HANDLE,
    sa: *const SecurityAttributes,
    protect: u32,
    max_high: u32,
    max_low: u32,
    name: *const u16,
    preferred_node: u32,
) -> HANDLE {
    let orig = ORIG_CREATE_FILE_MAPPING_NUMA_W.load(Ordering::Acquire);
    if orig == 0 {
        return null_mut();
    }
    let f: CreateFileMappingNumaWFn = unsafe { core::mem::transmute(orig) };
    let mut stripped = SecurityAttributes {
        n_length: 0,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 0,
    };
    let effective_sa = unsafe { strip_sa(sa, &mut stripped) };
    // Try original name first so real readable Windows system `Global\` objects
    // (e.g. `Global\__ComCatalogCache__`, RestartManager/RPC globals) are never shadowed.
    let res = unsafe {
        f(
            file,
            effective_sa,
            protect,
            max_high,
            max_low,
            name,
            preferred_node,
        )
    };
    if !res.is_null() {
        return res;
    }
    let first_err = unsafe { GetLastError() };
    if first_err == ERROR_ACCESS_DENIED
        && let Some(rewritten) = unsafe { maybe_rewrite_global_name(name) }
    {
        let retry = unsafe {
            f(
                file,
                effective_sa,
                protect,
                max_high,
                max_low,
                rewritten.as_ptr(),
                preferred_node,
            )
        };
        let retry_err = unsafe { GetLastError() };
        drop(rewritten);
        unsafe { SetLastError(retry_err) };
        return retry;
    }
    unsafe { SetLastError(first_err) };
    res
}

unsafe fn call_open_named_object_hook(
    orig_slot: &AtomicUsize,
    desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> HANDLE {
    let orig = orig_slot.load(Ordering::Acquire);
    if orig == 0 {
        return null_mut();
    }
    let f: OpenNamedObjectWFn = unsafe { core::mem::transmute(orig) };
    let res = unsafe { f(desired_access, inherit_handle, name) };
    if !res.is_null() {
        return res;
    }
    let first_err = unsafe { GetLastError() };
    if (first_err == ERROR_FILE_NOT_FOUND || first_err == ERROR_ACCESS_DENIED)
        && let Some(rewritten) = unsafe { maybe_rewrite_global_name(name) }
    {
        let retry = unsafe { f(desired_access, inherit_handle, rewritten.as_ptr()) };
        let retry_err = unsafe { GetLastError() };
        drop(rewritten);
        unsafe { SetLastError(retry_err) };
        return retry;
    }
    unsafe { SetLastError(first_err) };
    res
}

unsafe extern "system" fn hook_open_file_mapping_w(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> HANDLE {
    unsafe {
        call_open_named_object_hook(
            &ORIG_OPEN_FILE_MAPPING_W,
            desired_access,
            inherit_handle,
            name,
        )
    }
}

unsafe fn call_create_event_or_mutex_ex_hook(
    orig_slot: &AtomicUsize,
    sa: *const SecurityAttributes,
    name: *const u16,
    flags: u32,
    desired_access: u32,
) -> HANDLE {
    let orig = orig_slot.load(Ordering::Acquire);
    if orig == 0 {
        return null_mut();
    }
    let f: CreateEventOrMutexExWFn = unsafe { core::mem::transmute(orig) };
    let mut stripped = SecurityAttributes {
        n_length: 0,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 0,
    };
    let effective_sa = unsafe { strip_sa(sa, &mut stripped) };
    let res = unsafe { f(effective_sa, name, flags, desired_access) };
    if !res.is_null() {
        return res;
    }
    let first_err = unsafe { GetLastError() };
    if first_err == ERROR_ACCESS_DENIED
        && let Some(rewritten) = unsafe { maybe_rewrite_global_name(name) }
    {
        let retry = unsafe { f(effective_sa, rewritten.as_ptr(), flags, desired_access) };
        let retry_err = unsafe { GetLastError() };
        drop(rewritten);
        unsafe { SetLastError(retry_err) };
        return retry;
    }
    unsafe { SetLastError(first_err) };
    res
}

unsafe extern "system" fn hook_create_event_ex_w(
    sa: *const SecurityAttributes,
    name: *const u16,
    flags: u32,
    desired_access: u32,
) -> HANDLE {
    unsafe {
        call_create_event_or_mutex_ex_hook(&ORIG_CREATE_EVENT_EX_W, sa, name, flags, desired_access)
    }
}

unsafe extern "system" fn hook_open_event_w(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> HANDLE {
    unsafe { call_open_named_object_hook(&ORIG_OPEN_EVENT_W, desired_access, inherit_handle, name) }
}

unsafe extern "system" fn hook_create_mutex_ex_w(
    sa: *const SecurityAttributes,
    name: *const u16,
    flags: u32,
    desired_access: u32,
) -> HANDLE {
    unsafe {
        call_create_event_or_mutex_ex_hook(&ORIG_CREATE_MUTEX_EX_W, sa, name, flags, desired_access)
    }
}

unsafe extern "system" fn hook_open_mutex_w(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> HANDLE {
    unsafe { call_open_named_object_hook(&ORIG_OPEN_MUTEX_W, desired_access, inherit_handle, name) }
}

unsafe extern "system" fn hook_create_semaphore_ex_w(
    sa: *const SecurityAttributes,
    initial_count: i32,
    max_count: i32,
    name: *const u16,
    flags: u32,
    desired_access: u32,
) -> HANDLE {
    let orig = ORIG_CREATE_SEMAPHORE_EX_W.load(Ordering::Acquire);
    if orig == 0 {
        return null_mut();
    }
    let f: CreateSemaphoreExWFn = unsafe { core::mem::transmute(orig) };
    let mut stripped = SecurityAttributes {
        n_length: 0,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 0,
    };
    let effective_sa = unsafe { strip_sa(sa, &mut stripped) };
    let res = unsafe {
        f(
            effective_sa,
            initial_count,
            max_count,
            name,
            flags,
            desired_access,
        )
    };
    if !res.is_null() {
        return res;
    }
    let first_err = unsafe { GetLastError() };
    if first_err == ERROR_ACCESS_DENIED
        && let Some(rewritten) = unsafe { maybe_rewrite_global_name(name) }
    {
        let retry = unsafe {
            f(
                effective_sa,
                initial_count,
                max_count,
                rewritten.as_ptr(),
                flags,
                desired_access,
            )
        };
        let retry_err = unsafe { GetLastError() };
        drop(rewritten);
        unsafe { SetLastError(retry_err) };
        return retry;
    }
    unsafe { SetLastError(first_err) };
    res
}

unsafe extern "system" fn hook_open_semaphore_w(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> HANDLE {
    unsafe {
        call_open_named_object_hook(&ORIG_OPEN_SEMAPHORE_W, desired_access, inherit_handle, name)
    }
}

/// Queues `LoadLibraryW(dll_w_nul)` as an APC on a suspended child process of
/// the same architecture (32->32 or 64->64) using `ntdll!NtQueueApcThread`
/// directly so the caller's thread activation context (`rundll32.exe` or a
/// ComCtl32 v6 GUI installer) is never smuggled across address spaces.
unsafe fn inject_same_bitness_dll(child_process: HANDLE, child_thread: HANDLE, dll_w_nul: &[u16]) {
    const K32_W: [u16; 13] = [
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const NTDLL_W: [u16; 10] = [
        b'n' as u16,
        b't' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let k32 = unsafe { GetModuleHandleW(K32_W.as_ptr()) };
    let ntdll = unsafe { GetModuleHandleW(NTDLL_W.as_ptr()) };
    if k32.is_null() || ntdll.is_null() {
        return;
    }
    let Some(load_lib) = (unsafe { GetProcAddress(k32, c"LoadLibraryW".as_ptr().cast::<u8>()) })
    else {
        return;
    };
    let Some(p_nt_queue) =
        (unsafe { GetProcAddress(ntdll, c"NtQueueApcThread".as_ptr().cast::<u8>()) })
    else {
        return;
    };
    type NtQueueApcThreadFn = unsafe extern "system" fn(HANDLE, usize, usize, usize, usize) -> i32;
    let nt_queue: NtQueueApcThreadFn = unsafe { core::mem::transmute(p_nt_queue) };

    let byte_len = core::mem::size_of_val(dll_w_nul);
    let remote = unsafe {
        VirtualAllocEx(
            child_process,
            null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return;
    }
    let mut written = 0usize;
    if unsafe {
        WriteProcessMemory(
            child_process,
            remote,
            dll_w_nul.as_ptr().cast(),
            byte_len,
            &mut written,
        )
    } == 0
        || written != byte_len
    {
        return;
    }
    unsafe {
        let _ = nt_queue(child_thread, load_lib as usize, remote as usize, 0, 0);
    }
}

/// Exported `rundll32.exe` entrypoint invoked by 32-bit `holt_shim32.dll` via
/// `C:\Windows\Sysnative\rundll32.exe "<dir>\holt_shim.dll",InjectChild <hProc> <hThread>`
/// to queue 64-bit `holt_shim.dll` into a suspended 64-bit child process
/// (e.g. FreeArc `cls-magic2_x64.exe` spawned by 32-bit `setup.tmp`).
///
/// # Safety
/// Invoked by `rundll32.exe` with inherited handles to a suspended 64-bit child
/// process inside the same Holt sandbox.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InjectChildW(
    _hwnd: HANDLE,
    _hinst: HANDLE,
    cmdline: *const u16,
    _nshow: i32,
) {
    // Pin our DLL so `rundll32.exe`'s subsequent `FreeLibrary` cannot unmap
    // hooked `kernelbase` targets before `ExitProcess(0)` runs.
    let mut pinned: HMODULE = null_mut();
    unsafe {
        let _ = GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            InjectChildW as *const () as *const u16,
            &mut pinned,
        );
    }
    if cmdline.is_null() {
        return;
    }
    let mut cmd_len = 0usize;
    while cmd_len < 128 && unsafe { *cmdline.add(cmd_len) } != 0 {
        cmd_len += 1;
    }
    if cmd_len == 0 || cmd_len == 128 {
        return;
    }
    let cmd_slice = unsafe { core::slice::from_raw_parts(cmdline, cmd_len) };
    let Some((h_proc, h_thread)) = parse_two_decimal_handles_wide(cmd_slice) else {
        return;
    };
    let our_mod = OUR_MODULE.load(Ordering::Acquire) as HMODULE;
    if our_mod.is_null() {
        return;
    }
    let mut path_buf = [0u16; 520];
    let len = unsafe { GetModuleFileNameW(our_mod, path_buf.as_mut_ptr(), 500) } as usize;
    if len == 0 || len >= 500 {
        return;
    }
    path_buf[len] = 0;
    unsafe {
        inject_same_bitness_dll(h_proc as HANDLE, h_thread as HANDLE, &path_buf[..=len]);
    }
}

/// Propagates `holt_shim32.dll` (WoW64 child) or `holt_shim.dll` (x64 child)
/// into a suspended child process spawned during `holt install`.
unsafe fn inject_child_shim(child_process: HANDLE, child_thread: HANDLE) {
    let our_mod = OUR_MODULE.load(Ordering::Acquire) as HMODULE;
    if our_mod.is_null() {
        return;
    }
    let mut path_buf = [0u16; 520];
    // SAFETY: Queries our own DLL path to locate sibling `holt_shim*.dll`.
    let len = unsafe { GetModuleFileNameW(our_mod, path_buf.as_mut_ptr(), 500) } as usize;
    if len == 0 || len >= 500 {
        return;
    }
    let Some(slash) = path_buf[..len].iter().rposition(|&c| c == b'\\' as u16) else {
        return;
    };

    let mut is_wow64: i32 = 0;
    if unsafe { IsWow64Process(child_process, &mut is_wow64) } == 0 {
        return;
    }
    let child_is_x86 = is_wow64 != 0;

    let file_name: &[u8] = if child_is_x86 {
        b"holt_shim32.dll"
    } else {
        b"holt_shim.dll"
    };
    let dir_len = slash + 1;
    if dir_len + file_name.len() + 1 > path_buf.len() {
        return;
    }
    for (i, &b) in file_name.iter().enumerate() {
        path_buf[dir_len + i] = b as u16;
    }
    let total_units = dir_len + file_name.len() + 1;
    path_buf[total_units - 1] = 0;

    let same_bitness = cfg!(target_arch = "x86") == child_is_x86;
    if same_bitness {
        unsafe { inject_same_bitness_dll(child_process, child_thread, &path_buf[..total_units]) };
    } else {
        // 64-bit installer spawning a 32-bit WoW64 child: queue via `RtlQueueApcWow64Thread`.
        #[cfg(target_arch = "x86_64")]
        if child_is_x86 {
            unsafe { inject_wow64_from_x64(child_process, child_thread, &path_buf[..total_units]) };
        }
        // 32-bit WoW64 installer spawning a 64-bit child (e.g. `cls-magic2_x64.exe`):
        // bridge via 64-bit `Sysnative\rundll32.exe "<dll64>",InjectChild <hProc> <hThread>`.
        #[cfg(target_arch = "x86")]
        if !child_is_x86 {
            unsafe { inject_x64_from_x86(child_process, child_thread, &path_buf[..total_units]) };
        }
    }
}

#[cfg(target_arch = "x86")]
unsafe fn inject_x64_from_x86(child_process: HANDLE, child_thread: HANDLE, dll64_w_nul: &[u16]) {
    let cur = unsafe { GetCurrentProcess() };
    let mut self_wow64: i32 = 0;
    if unsafe { IsWow64Process(cur, &mut self_wow64) } == 0 || self_wow64 == 0 {
        return;
    }
    let orig = ORIG_CREATE_PROCESS_INTERNAL_W.load(Ordering::Acquire);
    if orig == 0 {
        return;
    }
    let create_proc: CreateProcessInternalWFn = unsafe { core::mem::transmute(orig) };

    let mut inh_proc: HANDLE = null_mut();
    if unsafe {
        DuplicateHandle(
            cur,
            child_process,
            cur,
            &mut inh_proc,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
        || inh_proc.is_null()
    {
        return;
    }
    let mut inh_thread: HANDLE = null_mut();
    if unsafe {
        DuplicateHandle(
            cur,
            child_thread,
            cur,
            &mut inh_thread,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
        || inh_thread.is_null()
    {
        unsafe { CloseHandle(inh_proc) };
        return;
    }

    let mut attr_size: usize = 0;
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size) };
    let mut attr_buf = vec![0u8; attr_size.max(64)];
    let attr_list = attr_buf.as_mut_ptr().cast();
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        unsafe {
            CloseHandle(inh_thread);
            CloseHandle(inh_proc);
        }
        return;
    }

    let mut handles = [inh_proc, inh_thread];
    let updated = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_mut_ptr().cast(),
            core::mem::size_of_val(&handles),
            null_mut(),
            null_mut(),
        )
    };
    if updated != 0 {
        const SYSROOT_ENV: [u16; 11] = [
            b'S' as u16,
            b'y' as u16,
            b's' as u16,
            b't' as u16,
            b'e' as u16,
            b'm' as u16,
            b'R' as u16,
            b'o' as u16,
            b'o' as u16,
            b't' as u16,
            0,
        ];
        let mut sysroot_buf = [0u16; 260];
        let sr_len = unsafe {
            GetEnvironmentVariableW(
                SYSROOT_ENV.as_ptr(),
                sysroot_buf.as_mut_ptr(),
                sysroot_buf.len() as u32,
            )
        } as usize;
        let sysroot = if sr_len > 0 && sr_len < sysroot_buf.len() {
            String::from_utf16_lossy(&sysroot_buf[..sr_len])
        } else {
            r"C:\Windows".to_string()
        };
        let rundll = format!(r"{sysroot}\Sysnative\rundll32.exe");
        let dll64_no_nul = dll64_w_nul.strip_suffix(&[0]).unwrap_or(dll64_w_nul);
        let dll64 = String::from_utf16_lossy(dll64_no_nul);
        let cmd = format!(
            "\"{rundll}\" \"{dll64}\",InjectChild {} {}",
            inh_proc as usize, inh_thread as usize
        );

        let app_w: Vec<u16> = rundll.encode_utf16().chain(core::iter::once(0)).collect();
        let mut cmd_w: Vec<u16> = cmd.encode_utf16().chain(core::iter::once(0)).collect();

        let mut si: STARTUPINFOEXW = unsafe { core::mem::zeroed() };
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = attr_list;

        let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
        let ok = unsafe {
            create_proc(
                null_mut(),
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                null(),
                null(),
                (&si as *const STARTUPINFOEXW).cast(),
                &mut pi,
                null_mut(),
            )
        };
        if ok != 0 {
            if !pi.hProcess.is_null() {
                unsafe {
                    let _ = WaitForSingleObject(pi.hProcess, 10_000);
                    CloseHandle(pi.hProcess);
                }
            }
            if !pi.hThread.is_null() {
                unsafe { CloseHandle(pi.hThread) };
            }
        }
    }

    unsafe {
        DeleteProcThreadAttributeList(attr_list);
        CloseHandle(inh_thread);
        CloseHandle(inh_proc);
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn inject_wow64_from_x64(child_process: HANDLE, child_thread: HANDLE, dll_w: &[u16]) {
    let Some(load_lib32) = (unsafe { resolve_wow64_load_library_w() }) else {
        return;
    };
    const NTDLL_W: [u16; 10] = [
        b'n' as u16,
        b't' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let ntdll = unsafe { GetModuleHandleW(NTDLL_W.as_ptr()) };
    if ntdll.is_null() {
        return;
    }
    let Some(p_queue) =
        (unsafe { GetProcAddress(ntdll, c"RtlQueueApcWow64Thread".as_ptr().cast::<u8>()) })
    else {
        return;
    };
    type RtlQueueApcWow64ThreadFn =
        unsafe extern "system" fn(HANDLE, usize, usize, usize, usize) -> i32;
    let queue_fn: RtlQueueApcWow64ThreadFn = unsafe { core::mem::transmute(p_queue) };

    let byte_len = core::mem::size_of_val(dll_w);
    let remote = unsafe {
        VirtualAllocEx(
            child_process,
            null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() || (remote as usize) > u32::MAX as usize {
        return;
    }
    let mut written = 0usize;
    if unsafe {
        WriteProcessMemory(
            child_process,
            remote,
            dll_w.as_ptr().cast(),
            byte_len,
            &mut written,
        )
    } == 0
        || written != byte_len
    {
        return;
    }
    unsafe {
        let _ = queue_fn(child_thread, load_lib32 as usize, remote as usize, 0, 0);
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn resolve_wow64_load_library_w() -> Option<u32> {
    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: HANDLE,
        object_name: *const UnicodeString,
        attributes: u32,
        security_descriptor: *const c_void,
        security_quality_of_service: *const c_void,
    }
    type NtOpenSectionFn =
        unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes) -> i32;
    type NtMapViewOfSectionFn = unsafe extern "system" fn(
        HANDLE,
        HANDLE,
        *mut *mut c_void,
        usize,
        usize,
        *const i64,
        *mut usize,
        u32,
        u32,
        u32,
    ) -> i32;
    type NtUnmapViewOfSectionFn = unsafe extern "system" fn(HANDLE, *mut c_void) -> i32;

    const NTDLL_W: [u16; 10] = [
        b'n' as u16,
        b't' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let ntdll = unsafe { GetModuleHandleW(NTDLL_W.as_ptr()) };
    if ntdll.is_null() {
        return None;
    }
    let open_sec: NtOpenSectionFn = unsafe {
        core::mem::transmute(GetProcAddress(
            ntdll,
            c"NtOpenSection".as_ptr().cast::<u8>(),
        )?)
    };
    let map_view: NtMapViewOfSectionFn = unsafe {
        core::mem::transmute(GetProcAddress(
            ntdll,
            c"NtMapViewOfSection".as_ptr().cast::<u8>(),
        )?)
    };
    let unmap_view: NtUnmapViewOfSectionFn = unsafe {
        core::mem::transmute(GetProcAddress(
            ntdll,
            c"NtUnmapViewOfSection".as_ptr().cast::<u8>(),
        )?)
    };

    const NAME_W: [u16; 26] = [
        b'\\' as u16,
        b'K' as u16,
        b'n' as u16,
        b'o' as u16,
        b'w' as u16,
        b'n' as u16,
        b'D' as u16,
        b'l' as u16,
        b'l' as u16,
        b's' as u16,
        b'3' as u16,
        b'2' as u16,
        b'\\' as u16,
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let us = UnicodeString {
        length: 50,
        maximum_length: 52,
        buffer: NAME_W.as_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &us,
        attributes: 0x40, // OBJ_CASE_INSENSITIVE
        security_descriptor: null(),
        security_quality_of_service: null(),
    };
    let mut sec: HANDLE = null_mut();
    if unsafe {
        open_sec(&mut sec, 0x0004 /* SECTION_MAP_READ */, &oa)
    } < 0
        || sec.is_null()
    {
        return None;
    }
    let mut base: *mut c_void = null_mut();
    let mut view_sz: usize = 0;
    let cur_proc = (-1isize) as HANDLE;
    let st = unsafe {
        map_view(
            sec,
            cur_proc,
            &mut base,
            0,
            0,
            null(),
            &mut view_sz,
            2, // ViewUnmap
            0,
            0x02, // PAGE_READONLY
        )
    };
    unsafe { CloseHandle(sec) };
    if st < 0 || base.is_null() {
        return None;
    }
    let rva = unsafe { find_pe32_export_rva(base.cast::<u8>(), view_sz, b"LoadLibraryW") };
    let base_u32 = u32::try_from(base as usize).ok();
    unsafe {
        let _ = unmap_view(cur_proc, base);
    }
    base_u32?.checked_add(rva?)
}

#[cfg(target_arch = "x86_64")]
unsafe fn find_pe32_export_rva(img: *const u8, img_len: usize, name: &[u8]) -> Option<u32> {
    if img_len < 0x100 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(img, img_len) };
    if u16::from_le_bytes([slice[0], slice[1]]) != IMAGE_DOS_SIGNATURE {
        return None;
    }
    let lfanew = i32::from_le_bytes([slice[0x3C], slice[0x3D], slice[0x3E], slice[0x3F]]) as usize;
    if lfanew + 0x78 + 8 > slice.len() {
        return None;
    }
    if u32::from_le_bytes([
        slice[lfanew],
        slice[lfanew + 1],
        slice[lfanew + 2],
        slice[lfanew + 3],
    ]) != IMAGE_NT_SIGNATURE
    {
        return None;
    }
    let opt = lfanew + 24;
    if u16::from_le_bytes([slice[opt], slice[opt + 1]]) != IMAGE_NT_OPTIONAL_HDR32_MAGIC {
        return None;
    }
    let exp_rva = u32::from_le_bytes([
        slice[opt + 96],
        slice[opt + 97],
        slice[opt + 98],
        slice[opt + 99],
    ]) as usize;
    if exp_rva == 0 || exp_rva + 40 > slice.len() {
        return None;
    }
    let num_names = u32::from_le_bytes([
        slice[exp_rva + 24],
        slice[exp_rva + 25],
        slice[exp_rva + 26],
        slice[exp_rva + 27],
    ]) as usize;
    let fn_rva = u32::from_le_bytes([
        slice[exp_rva + 28],
        slice[exp_rva + 29],
        slice[exp_rva + 30],
        slice[exp_rva + 31],
    ]) as usize;
    let nm_rva = u32::from_le_bytes([
        slice[exp_rva + 32],
        slice[exp_rva + 33],
        slice[exp_rva + 34],
        slice[exp_rva + 35],
    ]) as usize;
    let ord_rva = u32::from_le_bytes([
        slice[exp_rva + 36],
        slice[exp_rva + 37],
        slice[exp_rva + 38],
        slice[exp_rva + 39],
    ]) as usize;
    for i in 0..num_names {
        let no = nm_rva.checked_add(i * 4)?;
        if no + 4 > slice.len() {
            return None;
        }
        let s_rva =
            u32::from_le_bytes([slice[no], slice[no + 1], slice[no + 2], slice[no + 3]]) as usize;
        if s_rva + name.len() >= slice.len() {
            continue;
        }
        if &slice[s_rva..s_rva + name.len()] == name && slice[s_rva + name.len()] == 0 {
            let oo = ord_rva.checked_add(i * 2)?;
            let ord = u16::from_le_bytes([slice[oo], slice[oo + 1]]) as usize;
            let fo = fn_rva.checked_add(ord * 4)?;
            if fo + 4 > slice.len() {
                return None;
            }
            return Some(u32::from_le_bytes([
                slice[fo],
                slice[fo + 1],
                slice[fo + 2],
                slice[fo + 3],
            ]));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Opt-in SCM IAT stubs (`HOLT_SHIM_SCM=1`, enabled by `holt install --shim`)
// ---------------------------------------------------------------------------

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
struct ImageOptionalHeader32 {
    magic: u16,
    _pad: [u8; 94],
    data_directory: [ImageDataDirectory; 16],
}

#[repr(C)]
struct ImageOptionalHeader64 {
    magic: u16,
    _pad: [u8; 110],
    data_directory: [ImageDataDirectory; 16],
}

#[repr(C)]
struct ImageImportDescriptor {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name: u32,
    first_thunk: u32,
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

#[allow(clippy::too_many_arguments)]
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
        unsafe { SetLastError(ERROR_ACCESS_DENIED) };
        return null_mut();
    }
    SYNTHETIC_SVC_HANDLE as *mut c_void
}

#[allow(clippy::too_many_arguments)]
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

fn scm_replacement_for(fn_name: &str) -> Option<usize> {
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

unsafe fn patch_main_module_iat() {
    let base = unsafe { GetModuleHandleW(null()) } as usize;
    if base == 0 {
        return;
    }
    let dos = unsafe { &*(base as *const ImageDosHeader) };
    if dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 {
        return;
    }
    let nt_base = base + dos.e_lfanew as usize;
    let sig = unsafe { *(nt_base as *const u32) };
    if sig != IMAGE_NT_SIGNATURE {
        return;
    }
    let opt_base = nt_base + 24;
    let magic = unsafe { *(opt_base as *const u16) };
    let imp_dir = if magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && cfg!(target_arch = "x86_64") {
        let opt = unsafe { &*(opt_base as *const ImageOptionalHeader64) };
        &opt.data_directory[IMAGE_DIRECTORY_ENTRY_IMPORT]
    } else if magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && cfg!(target_arch = "x86") {
        let opt = unsafe { &*(opt_base as *const ImageOptionalHeader32) };
        &opt.data_directory[IMAGE_DIRECTORY_ENTRY_IMPORT]
    } else {
        return;
    };
    if imp_dir.virtual_address == 0 || imp_dir.size == 0 {
        return;
    }

    let mut desc = (base + imp_dir.virtual_address as usize) as *const ImageImportDescriptor;
    loop {
        let d = unsafe { &*desc };
        if d.name == 0 || d.first_thunk == 0 {
            break;
        }
        let dll_cstr = unsafe { CStr::from_ptr((base + d.name as usize) as *const c_char) };
        if let Ok(dll_name) = dll_cstr.to_str()
            && is_scm_import_dll(dll_name)
            && d.original_first_thunk != 0
        {
            unsafe {
                patch_thunk_table(
                    base,
                    (base + d.original_first_thunk as usize) as *const usize,
                    (base + d.first_thunk as usize) as *mut usize,
                );
            }
        }
        desc = unsafe { desc.add(1) };
    }
}

unsafe fn patch_thunk_table(base: usize, mut orig: *const usize, mut iat: *mut usize) {
    loop {
        let entry = unsafe { *orig };
        if entry == 0 {
            break;
        }
        if (entry & IMAGE_ORDINAL_FLAG_USIZE) == 0 {
            let name_ptr = (base + entry + 2) as *const c_char;
            let cstr = unsafe { CStr::from_ptr(name_ptr) };
            if let Ok(fn_name) = cstr.to_str()
                && let Some(target_addr) = scm_replacement_for(fn_name)
            {
                let mut old_prot = 0u32;
                if unsafe {
                    VirtualProtect(
                        iat.cast::<c_void>(),
                        size_of::<usize>(),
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
                            size_of::<usize>(),
                            old_prot,
                            &mut ignored,
                        );
                    }
                }
            }
        }
        unsafe {
            orig = orig.add(1);
            iat = iat.add(1);
        }
    }
}

//! Shared Win32 handle guards and SDDL security descriptor helpers.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorSacl,
    LABEL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, RevertToSelf,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;

use crate::driver::to_wide_nul;

/// RAII wrapper closing a non-null Win32 `HANDLE` on drop.
pub struct HandleGuard(pub HANDLE);

// SAFETY: Win32 kernel handles are process-global values safe to transfer across threads.
unsafe impl Send for HandleGuard {}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Owned Win32 handle.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// RAII wrapper freeing a Win32 heap allocation via `LocalFree` on drop.
pub struct LocalMemGuard(pub *mut c_void);

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by Win32 security APIs and freed via `LocalFree`.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// RAII guard for `ImpersonateNamedPipeClient` / `RevertToSelf`.
pub(crate) struct PipeImpersonationGuard;

impl PipeImpersonationGuard {
    pub(crate) fn begin(pipe: HANDLE) -> Result<Self, String> {
        // SAFETY: Impersonates the connected named-pipe client on the current worker thread.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(format!(
                "ImpersonateNamedPipeClient failed: Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(Self)
    }
}

impl Drop for PipeImpersonationGuard {
    fn drop(&mut self) {
        // SAFETY: Restores worker thread token to `LocalSystem`.
        unsafe { RevertToSelf() };
    }
}

/// Converts an SDDL string into an owned security descriptor (`LocalMemGuard`).
/// Fails closed (never returns a null descriptor).
pub fn sddl_to_sd(sddl: &str, context: &str) -> Result<LocalMemGuard, String> {
    let sddl_wide = to_wide_nul(sddl);
    let mut sd: *mut c_void = null_mut();
    // SAFETY: Valid NUL-terminated SDDL string; freed by `LocalMemGuard`.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW({context}) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(LocalMemGuard(sd))
}

/// Creates `path` (if missing) with the security descriptor encoded by `sddl`.
pub fn create_dir_with_sddl(path: &str, sddl: &str) -> Result<(), String> {
    const ERROR_ALREADY_EXISTS: u32 = 183;
    let sd = sddl_to_sd(sddl, path)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let path_wide = to_wide_nul(path);
    // SAFETY: Valid NUL-terminated UTF-16 path and `SECURITY_ATTRIBUTES`.
    let ok = unsafe { CreateDirectoryW(path_wide.as_ptr(), &sa) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_ALREADY_EXISTS {
            return Err(format!(
                "CreateDirectoryW({path}) failed: Win32 error {err}"
            ));
        }
    }
    Ok(())
}

/// Applies a protected DACL (and optional mandatory label SACL) from `sddl` onto `path`.
pub fn apply_protected_sddl(path: &Path, sddl: &str, apply_label: bool) -> Result<(), String> {
    let label = path.display().to_string();
    let sd = sddl_to_sd(sddl, &label)?;

    let mut dacl_present = 0i32;
    let mut dacl_defaulted = 0i32;
    let mut dacl = null_mut();
    // SAFETY: Extracts DACL pointer owned by `sd`.
    if unsafe { GetSecurityDescriptorDacl(sd.0, &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
        == 0
        || dacl_present == 0
    {
        return Err(format!(
            "GetSecurityDescriptorDacl({label}) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let mut sec_info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    let mut sacl = null_mut();
    if apply_label {
        let mut sacl_present = 0i32;
        let mut sacl_defaulted = 0i32;
        // SAFETY: Extracts SACL/mandatory label pointer owned by `sd`.
        if unsafe {
            GetSecurityDescriptorSacl(sd.0, &mut sacl_present, &mut sacl, &mut sacl_defaulted)
        } == 0
            || sacl_present == 0
        {
            return Err(format!(
                "GetSecurityDescriptorSacl({label}) failed: Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        sec_info |= LABEL_SECURITY_INFORMATION;
    }

    let mut path_w = to_wide_nul(&path.to_string_lossy());
    // SAFETY: Applies protected DACL (and mandatory label when requested) on `path`.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            sec_info,
            null_mut(),
            null_mut(),
            dacl,
            sacl,
        )
    };
    if rc != 0 {
        return Err(format!(
            "SetNamedSecurityInfoW({label}) failed: Win32 error {rc}"
        ));
    }
    Ok(())
}

//! Per-sandbox private registry hive lifecycle (`C:\HoltBoxes\<id>\reg\overlay.hiv`
//! mounted at `\REGISTRY\MACHINE\HOLTBOX_<ID>` for Ring 0 `CmRegisterCallbackEx` CoW).

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LUID, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION,
    LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, RegCloseKey, RegLoadAppKeyW, RegLoadKeyW,
    RegOpenKeyExW, RegSetKeySecurity, RegUnLoadKeyW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::driver::to_wide_nul;

const WRITE_DAC_RIGHT: u32 = 0x0004_0000;
const WRITE_OWNER_RIGHT: u32 = 0x0008_0000;

/// Creates (if needed) `C:\HoltBoxes\<box_id>\reg\overlay.hiv`, mounts it at
/// `HKLM\HOLTBOX_<BOX_ID_UPPER>`, and applies an inheritable Low-IL writable
/// security descriptor so sandboxed processes can operate inside it.
pub fn mount_box_hive(box_id_hex: &str) -> Result<(), String> {
    enable_privilege("SeBackupPrivilege")?;
    enable_privilege("SeRestorePrivilege")?;

    let reg_dir = format!(r"C:\HoltBoxes\{box_id_hex}\reg");
    std::fs::create_dir_all(&reg_dir)
        .map_err(|e| format!("failed creating registry dir {reg_dir}: {e}"))?;
    let hive_path = format!(r"{reg_dir}\overlay.hiv");

    // Initialize a valid empty hive file via `RegLoadAppKeyW` + `RegCloseKey`.
    if !std::path::Path::new(&hive_path).exists() {
        let hive_wide = to_wide_nul(&hive_path);
        let mut app_key: HKEY = null_mut();
        // SAFETY: Valid UTF-16 path; creates an empty Windows registry hive file on disk.
        let rc = unsafe { RegLoadAppKeyW(hive_wide.as_ptr(), &mut app_key, KEY_ALL_ACCESS, 0, 0) };
        if rc != 0 {
            return Err(format!(
                "RegLoadAppKeyW({hive_path}) failed: Win32 error {rc}"
            ));
        }
        // SAFETY: Closes app hive handle, flushing the empty hive file to disk.
        unsafe { RegCloseKey(app_key) };
    }

    let subkey_name = format!("HOLTBOX_{}", box_id_hex.to_ascii_uppercase());
    let subkey_wide = to_wide_nul(&subkey_name);
    let hive_wide = to_wide_nul(&hive_path);

    // SAFETY: `SeRestorePrivilege` is enabled; mounts private hive under `HKLM\HOLTBOX_<ID>`.
    let rc = unsafe { RegLoadKeyW(HKEY_LOCAL_MACHINE, subkey_wide.as_ptr(), hive_wide.as_ptr()) };
    if rc != 0 {
        return Err(format!(
            "RegLoadKeyW({subkey_name}, {hive_path}) failed: Win32 error {rc}"
        ));
    }

    if let Err(e) = apply_low_il_hive_acl(&subkey_name) {
        let _ = unmount_box_hive(box_id_hex);
        return Err(e);
    }

    Ok(())
}

/// Unmounts `HKLM\HOLTBOX_<BOX_ID_UPPER>` after all sandbox processes have exited.
pub fn unmount_box_hive(box_id_hex: &str) -> Result<(), String> {
    let _ = enable_privilege("SeRestorePrivilege");
    let subkey_name = format!("HOLTBOX_{}", box_id_hex.to_ascii_uppercase());
    let subkey_wide = to_wide_nul(&subkey_name);

    // Retry briefly while exiting process handles finish closing in the kernel.
    let mut last_rc = 0u32;
    for _ in 0..10 {
        // SAFETY: Valid NUL-terminated subkey under `HKEY_LOCAL_MACHINE`.
        let rc = unsafe { RegUnLoadKeyW(HKEY_LOCAL_MACHINE, subkey_wide.as_ptr()) };
        if rc == 0 || rc == 2 {
            return Ok(());
        }
        last_rc = rc;
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "RegUnLoadKeyW({subkey_name}) failed: Win32 error {last_rc}"
    ))
}

fn apply_low_il_hive_acl(subkey_name: &str) -> Result<(), String> {
    let subkey_wide = to_wide_nul(subkey_name);
    let mut hkey: HKEY = null_mut();
    // SAFETY: Opens mounted per-box hive root to set DACL + Low Mandatory Label.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_wide.as_ptr(),
            0,
            KEY_ALL_ACCESS | WRITE_DAC_RIGHT | WRITE_OWNER_RIGHT,
            &mut hkey,
        )
    };
    if rc != 0 {
        return Err(format!(
            "RegOpenKeyExW({subkey_name}) failed: Win32 error {rc}"
        ));
    }

    let sddl = to_wide_nul("D:(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KA;;;WD)S:(ML;CI;NW;;;LW)");
    let mut sd: *mut c_void = null_mut();
    // SAFETY: Valid SDDL string; freed with `LocalFree`.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { RegCloseKey(hkey) };
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: Win32 error {err}"
        ));
    }

    // SAFETY: Applies inheritable DACL and Low Mandatory Label to the private hive root.
    let sec_rc = unsafe {
        RegSetKeySecurity(
            hkey,
            DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            sd,
        )
    };
    // SAFETY: Frees SDDL security descriptor and closes registry handle.
    unsafe {
        LocalFree(sd);
        RegCloseKey(hkey);
    }

    if sec_rc != 0 {
        return Err(format!(
            "RegSetKeySecurity({subkey_name}) failed: Win32 error {sec_rc}"
        ));
    }
    Ok(())
}

fn enable_privilege(name: &str) -> Result<(), String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: Opens current `HoltSvc` process token for privilege adjustment.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(format!(
            "OpenProcessToken(current) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let wide = to_wide_nul(name);
    let mut luid: LUID = unsafe { zeroed() };
    // SAFETY: Looks up privilege LUID on local machine.
    let ok = unsafe { LookupPrivilegeValueW(null(), wide.as_ptr(), &mut luid) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(token) };
        return Err(format!(
            "LookupPrivilegeValueW({name}) failed: Win32 error {err}"
        ));
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: Enables the single looked-up privilege in our service token.
    let adj = unsafe {
        AdjustTokenPrivileges(
            token,
            0,
            &tp,
            size_of::<TOKEN_PRIVILEGES>() as u32,
            null_mut(),
            null_mut(),
        )
    };
    let err = unsafe { GetLastError() };
    // SAFETY: Closes owned token handle.
    unsafe { CloseHandle(token) };

    if adj == 0 || err != 0 {
        return Err(format!(
            "AdjustTokenPrivileges({name}) failed: Win32 error {err}"
        ));
    }
    Ok(())
}

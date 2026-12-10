//! Per-sandbox private registry hive lifecycle (`C:\HoltBoxes\<id>\reg\overlay.hiv`
//! mounted under non-enumerable `\Registry\A\HOLT_<ID>` via `NtLoadKeyEx` with
//! `REG_APP_HIVE` for Ring 0 `CmRegisterCallbackEx` CoW).

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::System::Registry::{
    KeyBasicInformation, KeyValueBasicInformation, KeyValueFullInformation, NtEnumerateKey,
    NtEnumerateValueKey, NtOpenKey,
};
use windows_sys::Win32::Foundation::{
    GetLastError, HANDLE, LUID, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_KEY_DELETED, STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND, UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Registry::{
    HKEY, KEY_ALL_ACCESS, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegLoadAppKeyW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::driver::to_wide_nul;
use crate::installer::RunOnceEntry;
use crate::security::HandleGuard;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtLoadKeyEx(
        target_key: *const OBJECT_ATTRIBUTES,
        source_file: *const OBJECT_ATTRIBUTES,
        flags: u32,
        trust_class_key: HANDLE,
        event: HANDLE,
        desired_access: u32,
        root_handle: *mut HANDLE,
        io_status: *mut c_void,
    ) -> i32;
}

const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
/// Loads the hive under `\Registry\A` returning a root handle that unmounts on close.
/// Intentionally omits `REG_PROCESS_APPKEY` (`0x20`) so Ring 0 `KernelMode` opens
/// from sandboxed process threads can target `\Registry\A\HOLT_<ID>`.
const REG_APP_HIVE: u32 = 0x0000_0010;
/// Registry value names are at most 16,383 characters; buffer includes `KEY_VALUE_*_INFORMATION` header.
const INITIAL_VALUE_BUF_BYTES: usize = 32 + 16_384 * 2;
/// Registry key names are at most 255 characters; buffer includes `KEY_BASIC_INFORMATION` header.
const INITIAL_KEY_BUF_BYTES: usize = 32 + 256 * 2;

/// Creates (if needed) `C:\HoltBoxes\<box_id>\reg\overlay.hiv`, mounts it at
/// `\Registry\A\HOLT_<BOX_ID_UPPER>` via `NtLoadKeyEx(REG_APP_HIVE)` (which
/// initializes a Low-IL container-inheritable SD), and returns the owned root
/// handle. Dropping the returned [`HandleGuard`] automatically unloads the hive.
pub fn mount_box_hive(box_id_hex: &str) -> Result<HandleGuard, String> {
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

    let target_nt = active_hive_nt_path(box_id_hex);
    let source_nt = format!(r"\??\{hive_path}");
    nt_load_app_hive(&target_nt, &source_nt, KEY_ALL_ACCESS)
}

/// Enumerates all virtualized keys and value names inside `box_id_hex`'s
/// `overlay.hiv`. Active boxes pass a duplicated root handle; inactive boxes
/// temporarily mount `\Registry\A\HOLTDIFF_<ID>` and unload when closed.
pub fn enumerate_box_hive(
    box_id_hex: &str,
    active_hive_root: Option<HandleGuard>,
) -> Result<Vec<crate::rpc::DiffRegEntry>, String> {
    let hive_path = format!(r"C:\HoltBoxes\{box_id_hex}\reg\overlay.hiv");
    if !std::path::Path::new(&hive_path).is_file() {
        return Ok(Vec::new());
    }

    let mut out = with_hive_root(box_id_hex, &hive_path, active_hive_root, |root| {
        let mut out = Vec::new();
        let mut val_buf = vec![0u8; INITIAL_VALUE_BUF_BYTES];
        walk_reg_key(root, "", &mut val_buf, &mut out)?;
        Ok(out)
    })?;

    out.sort_by(|a, b| a.key_path.cmp(&b.key_path));
    Ok(out)
}

/// Captures `Run` and `RunOnce` string values written into `box_id_hex`'s
/// overlay hive during a sandboxed installation.
pub fn capture_run_entries_from_hive(box_id_hex: &str) -> Result<Vec<RunOnceEntry>, String> {
    let hive_path = format!(r"C:\HoltBoxes\{box_id_hex}\reg\overlay.hiv");
    if !std::path::Path::new(&hive_path).is_file() {
        return Ok(Vec::new());
    }

    with_hive_root(box_id_hex, &hive_path, None, |root| {
        let mut entries = Vec::new();
        let mut val_buf = vec![0u8; INITIAL_VALUE_BUF_BYTES];
        walk_run_keys(root, "", &mut val_buf, &mut entries)?;
        Ok(entries)
    })
}

fn active_hive_nt_path(box_id_hex: &str) -> String {
    format!(r"\Registry\A\HOLT_{}", box_id_hex.to_ascii_uppercase())
}

fn diff_hive_nt_path(box_id_hex: &str) -> String {
    format!(r"\Registry\A\HOLTDIFF_{}", box_id_hex.to_ascii_uppercase())
}

fn with_nt_oa<T>(root: HANDLE, name: &str, f: impl FnOnce(*const OBJECT_ATTRIBUTES) -> T) -> T {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let byte_len = (wide.len() * size_of::<u16>()) as u16;
    let us = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: if wide.is_empty() {
            null_mut()
        } else {
            wide.as_mut_ptr()
        },
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root,
        ObjectName: &us,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    f(&oa)
}

fn nt_load_app_hive(
    target_nt: &str,
    source_nt: &str,
    desired_access: u32,
) -> Result<HandleGuard, String> {
    let mut root_handle: HANDLE = null_mut();
    let st = with_nt_oa(null_mut(), target_nt, |target_oa| {
        with_nt_oa(null_mut(), source_nt, |source_oa| {
            // SAFETY: `SeRestorePrivilege` is enabled; both `OBJECT_ATTRIBUTES` point
            // to live `UNICODE_STRING` buffers for the duration of the call.
            unsafe {
                NtLoadKeyEx(
                    target_oa,
                    source_oa,
                    REG_APP_HIVE,
                    null_mut(),
                    null_mut(),
                    desired_access,
                    &mut root_handle,
                    null_mut(),
                )
            }
        })
    });
    if st < 0 || root_handle.is_null() {
        return Err(format!(
            "NtLoadKeyEx({target_nt}, {source_nt}) failed: NTSTATUS 0x{:08X}",
            st as u32
        ));
    }
    Ok(HandleGuard(root_handle))
}

fn nt_open_key(root: HANDLE, subkey: &str, access: u32) -> Result<HANDLE, i32> {
    with_nt_oa(root, subkey, |oa| {
        let mut hkey: HANDLE = null_mut();
        // SAFETY: Valid output handle pointer and initialized `OBJECT_ATTRIBUTES`.
        let st = unsafe { NtOpenKey(&mut hkey, access, oa) };
        if st < 0 || hkey.is_null() {
            Err(st)
        } else {
            Ok(hkey)
        }
    })
}

fn with_hive_root<T>(
    box_id_hex: &str,
    hive_path: &str,
    active_hive_root: Option<HandleGuard>,
    f: impl FnOnce(HANDLE) -> Result<T, String>,
) -> Result<T, String> {
    let guard = match active_hive_root {
        Some(g) => g,
        None => {
            enable_privilege("SeRestorePrivilege")?;
            let mount_nt = diff_hive_nt_path(box_id_hex);
            let source_nt = format!(r"\??\{hive_path}");
            nt_load_app_hive(&mount_nt, &source_nt, KEY_READ)?
        }
    };
    f(guard.0)
}

fn decode_utf16_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn nt_enum_retry<T>(
    buf: &mut Vec<u8>,
    mut call: impl FnMut(&mut [u8], &mut u32) -> i32,
    parse: impl FnOnce(&[u8]) -> T,
) -> Result<Option<T>, i32> {
    loop {
        let mut needed = 0u32;
        let st = call(buf.as_mut_slice(), &mut needed);
        if st == STATUS_NO_MORE_ENTRIES {
            return Ok(None);
        }
        if st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL {
            let new_len = (needed as usize).max(buf.len() * 2);
            buf.resize(new_len, 0);
            continue;
        }
        if st < 0 {
            return Err(st);
        }
        return Ok(Some(parse(buf)));
    }
}

fn enum_value_basic(hkey: HANDLE, idx: u32, buf: &mut Vec<u8>) -> Result<Option<String>, i32> {
    nt_enum_retry(
        buf,
        |b, needed| unsafe {
            // SAFETY: Valid registry handle and mutable output byte buffer.
            NtEnumerateValueKey(
                hkey,
                idx,
                KeyValueBasicInformation,
                b.as_mut_ptr().cast(),
                b.len() as u32,
                needed,
            )
        },
        |b| {
            // `KEY_VALUE_BASIC_INFORMATION`: TitleIndex(4), Type(4), NameLength(4), Name(...)
            let name_len = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
            let end = 12usize.saturating_add(name_len).min(b.len());
            decode_utf16_bytes(&b[12..end])
        },
    )
}

fn enum_value_full_string(
    hkey: HANDLE,
    idx: u32,
    buf: &mut Vec<u8>,
) -> Result<Option<(String, Option<String>)>, i32> {
    nt_enum_retry(
        buf,
        |b, needed| unsafe {
            // SAFETY: Valid registry handle and mutable output byte buffer.
            NtEnumerateValueKey(
                hkey,
                idx,
                KeyValueFullInformation,
                b.as_mut_ptr().cast(),
                b.len() as u32,
                needed,
            )
        },
        |b| {
            // `KEY_VALUE_FULL_INFORMATION`: TitleIndex(4), Type(4), DataOffset(4), DataLength(4), NameLength(4), Name(...)
            let val_type = u32::from_le_bytes(b[4..8].try_into().unwrap());
            let data_offset = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
            let data_len = u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize;
            let name_len = u32::from_le_bytes(b[16..20].try_into().unwrap()) as usize;
            let name_end = 20usize.saturating_add(name_len).min(b.len());
            let name = decode_utf16_bytes(&b[20..name_end]);

            let data = if (val_type == REG_SZ || val_type == REG_EXPAND_SZ)
                && data_offset <= b.len()
                && data_len > 0
            {
                let data_end = data_offset.saturating_add(data_len).min(b.len());
                let s = decode_utf16_bytes(&b[data_offset..data_end]);
                Some(s.trim_end_matches('\0').to_string())
            } else {
                None
            };
            (name, data)
        },
    )
}

fn enum_subkey_name(hkey: HANDLE, idx: u32, buf: &mut Vec<u8>) -> Result<Option<String>, i32> {
    nt_enum_retry(
        buf,
        |b, needed| unsafe {
            // SAFETY: Valid registry handle and mutable output byte buffer.
            NtEnumerateKey(
                hkey,
                idx,
                KeyBasicInformation,
                b.as_mut_ptr().cast(),
                b.len() as u32,
                needed,
            )
        },
        |b| {
            // `KEY_BASIC_INFORMATION`: LastWriteTime(8), TitleIndex(4), NameLength(4), Name(...)
            let name_len = u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize;
            let end = 16usize.saturating_add(name_len).min(b.len());
            decode_utf16_bytes(&b[16..end])
        },
    )
}

fn walk_reg_key(
    hkey: HANDLE,
    prefix: &str,
    val_buf: &mut Vec<u8>,
    out: &mut Vec<crate::rpc::DiffRegEntry>,
) -> Result<(), String> {
    let key_label = if prefix.is_empty() {
        "<hive root>"
    } else {
        prefix
    };
    let mut values = Vec::new();
    let mut val_idx = 0u32;
    loop {
        match enum_value_basic(hkey, val_idx, val_buf) {
            Ok(Some(s)) => {
                values.push(if s.is_empty() {
                    "(Default)".to_string()
                } else {
                    s
                });
                val_idx += 1;
            }
            Ok(None) => break,
            Err(STATUS_KEY_DELETED) => return Ok(()),
            Err(st) => {
                return Err(format!(
                    "NtEnumerateValueKey({key_label}, index {val_idx}) failed: NTSTATUS 0x{:08X}",
                    st as u32
                ));
            }
        }
    }

    if !prefix.is_empty() {
        out.push(crate::rpc::DiffRegEntry {
            key_path: format!(r"\REGISTRY\{prefix}"),
            values,
        });
    }

    let mut sub_idx = 0u32;
    let mut key_buf = vec![0u8; INITIAL_KEY_BUF_BYTES];
    loop {
        let child_name = match enum_subkey_name(hkey, sub_idx, &mut key_buf) {
            Ok(Some(name)) => name,
            Ok(None) => return Ok(()),
            Err(STATUS_KEY_DELETED) => return Ok(()),
            Err(st) => {
                return Err(format!(
                    "NtEnumerateKey({key_label}, index {sub_idx}) failed: NTSTATUS 0x{:08X}",
                    st as u32
                ));
            }
        };
        let next_prefix = if prefix.is_empty() {
            child_name.clone()
        } else {
            format!(r"{prefix}\{child_name}")
        };
        match nt_open_key(hkey, &child_name, KEY_READ) {
            Ok(child_h) => {
                let _guard = HandleGuard(child_h);
                walk_reg_key(child_h, &next_prefix, val_buf, out)?;
            }
            // A key deleted by a running box between enumeration and open is gone, not unreadable.
            Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_KEY_DELETED) => {}
            Err(st) => {
                return Err(format!(
                    "NtOpenKey({next_prefix}) failed: NTSTATUS 0x{:08X}",
                    st as u32
                ));
            }
        }
        sub_idx += 1;
    }
}

fn is_run_key_path(prefix: &str) -> bool {
    let lower = prefix.to_ascii_lowercase();
    lower.ends_with(r"\software\microsoft\windows\currentversion\run")
        || lower.ends_with(r"\software\microsoft\windows\currentversion\runonce")
}

fn walk_run_keys(
    hkey: HANDLE,
    prefix: &str,
    val_buf: &mut Vec<u8>,
    out: &mut Vec<RunOnceEntry>,
) -> Result<(), String> {
    if is_run_key_path(prefix) {
        let mut val_idx = 0u32;
        while let Ok(Some((name, data))) = enum_value_full_string(hkey, val_idx, val_buf) {
            if let Some(cmd) = data
                && !cmd.is_empty()
            {
                out.push(RunOnceEntry {
                    registry_key: format!(r"\REGISTRY\{prefix}"),
                    value_name: if name.is_empty() {
                        "(Default)".to_string()
                    } else {
                        name
                    },
                    command: cmd,
                });
            }
            val_idx += 1;
        }
    }

    let mut sub_idx = 0u32;
    let mut key_buf = vec![0u8; INITIAL_KEY_BUF_BYTES];
    while let Ok(Some(child_name)) = enum_subkey_name(hkey, sub_idx, &mut key_buf) {
        let next_prefix = if prefix.is_empty() {
            child_name.clone()
        } else {
            format!(r"{prefix}\{child_name}")
        };
        if let Ok(child_h) = nt_open_key(hkey, &child_name, KEY_READ) {
            let _guard = HandleGuard(child_h);
            walk_run_keys(child_h, &next_prefix, val_buf, out)?;
        }
        sub_idx += 1;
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
    let _tok_guard = HandleGuard(token);

    let wide = to_wide_nul(name);
    let mut luid: LUID = unsafe { zeroed() };
    // SAFETY: Looks up privilege LUID on local machine.
    if unsafe { LookupPrivilegeValueW(null(), wide.as_ptr(), &mut luid) } == 0 {
        return Err(format!(
            "LookupPrivilegeValueW({name}) failed: Win32 error {}",
            unsafe { GetLastError() }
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
    if adj == 0 || err != 0 {
        return Err(format!(
            "AdjustTokenPrivileges({name}) failed: Win32 error {err}"
        ));
    }
    Ok(())
}

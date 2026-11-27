//! Fail-closed suspended-birth launcher: Low-IL Restricted Token, strict Job
//! Object UI/process limits, mitigation policies, and kernel `RegisterBox`
//! handshake prior to `ResumeThread`.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use holt_policy::{
    ExpansionContext, MountRule, Profile, ProfileMountMode, ProfileTier, compile_profile,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
    DuplicateTokenEx, GetSecurityDescriptorDacl, GetTokenInformation, LookupAccountSidW,
    PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
    SecurityIdentification, SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
    TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenImpersonation, TokenIntegrityLevel,
    TokenPrimary, TokenSessionId, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, QueryDosDeviceW};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessAsUserW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, GetProcessTimes, INFINITE,
    InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, QueueUserAPC, ResumeThread, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn WTSGetActiveConsoleSessionId() -> u32;
}

#[link(name = "wtsapi32")]
unsafe extern "system" {
    fn WTSQueryUserToken(session_id: u32, ph_token: *mut HANDLE) -> i32;
}

use crate::driver::{DriverPort, to_wide_nul};
use crate::rpc::BoxStats;

const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: usize = 0x0002_0007;
const PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON: u64 = 1u64 << 24;
const PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 1u64 << 52;
const PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 1u64 << 56;

static BOX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Owned active sandbox handles (closing `job_handle` terminates the entire tree).
pub struct ActiveBox {
    pub box_id: [u8; 16],
    pub name: String,
    pub owner_sid: String,
    pub root_pid: u32,
    pub job_handle: HANDLE,
    pub process_handle: HANDLE,
    pub _desktop: Option<crate::desktop::IsolatedDesktop>,
}

// SAFETY: Windows kernel handles are process-global values safe to transfer across threads.
unsafe impl Send for ActiveBox {}

impl Drop for ActiveBox {
    fn drop(&mut self) {
        if !self.process_handle.is_null() && self.process_handle != INVALID_HANDLE_VALUE {
            // SAFETY: Owned Win32 handle.
            unsafe { CloseHandle(self.process_handle) };
        }
        if !self.job_handle.is_null() && self.job_handle != INVALID_HANDLE_VALUE {
            // SAFETY: Closing Job Object with `KILL_ON_JOB_CLOSE` tears down all members.
            unsafe { CloseHandle(self.job_handle) };
        }
        let hex = crate::rpc::format_box_id(&self.box_id);
        let _ = crate::reg_hive::unmount_box_hive(&hex);
    }
}

pub struct LaunchOutcome {
    pub active_box: Option<ActiveBox>,
    pub box_id: [u8; 16],
    pub root_pid: u32,
    pub exit_code: Option<u32>,
    pub stats: Option<BoxStats>,
}

/// Launches `exe_path` inside a newly registered Ring 0 sandbox on behalf of `caller_pid`
/// with zero user-mode DLL injection.
pub fn launch_sandboxed(
    driver: &DriverPort,
    caller_pid: u32,
    profile_toml: &str,
    exe_path: &str,
    args: &[String],
    cwd: Option<&str>,
    wait: bool,
) -> Result<LaunchOutcome, String> {
    launch_sandboxed_with_shim(
        driver,
        caller_pid,
        profile_toml,
        exe_path,
        args,
        cwd,
        wait,
        None,
    )
}

/// Launches `exe_path` inside a newly registered Ring 0 sandbox, optionally
/// queueing the opt-in installer shim DLL on the suspended primary thread
/// (used exclusively by `holt install --shim`).
#[allow(clippy::too_many_arguments)]
pub fn launch_sandboxed_with_shim(
    driver: &DriverPort,
    caller_pid: u32,
    profile_toml: &str,
    exe_path: &str,
    args: &[String],
    cwd: Option<&str>,
    wait: bool,
    install_shim_dll: Option<&Path>,
) -> Result<LaunchOutcome, String> {
    let mut profile = Profile::from_toml(profile_toml).map_err(|e| e.to_string())?;
    let (caller_token, username, owner_sid) = open_caller_token_and_identity(caller_pid)?;
    let _token_guard = HandleGuard(caller_token);

    let ctx = build_expansion_context(&username)?;

    let low_token = create_low_il_restricted_token(caller_token, &username)?;
    let _low_guard = HandleGuard(low_token);

    let job = create_job_object()?;
    let box_id = generate_box_id(caller_pid);
    let box_id_hex = crate::rpc::format_box_id(&box_id);
    prepare_box_delta_dirs(&box_id_hex, &owner_sid)?;

    // Mount per-box host portal directories: `Portal\In` (ReadOnly) and `Portal\Out` (DirectRw).
    profile.mounts.push(MountRule {
        path: format!(r"C:\HoltBoxes\{box_id_hex}\Portal\In"),
        mode: ProfileMountMode::ReadOnly,
    });
    profile.mounts.push(MountRule {
        path: format!(r"C:\HoltBoxes\{box_id_hex}\Portal\Out"),
        mode: ProfileMountMode::DirectRw,
    });
    let compiled = compile_profile(&profile, &ctx).map_err(|e| e.to_string())?;

    crate::reg_hive::mount_box_hive(&box_id_hex, &owner_sid)?;
    let mut hive_guard = HiveMountGuard(Some(box_id_hex.clone()));
    let box_root_nt = format!(
        r"{}\HoltBoxes\{}",
        ctx.drive_map
            .get(&'C')
            .cloned()
            .unwrap_or_else(|| r"\Device\HarddiskVolume3".to_string()),
        box_id_hex
    );

    let isolated_desktop = if profile.tier == ProfileTier::SecureDesktop {
        let target_session = query_token_session_id(low_token)?;
        Some(crate::desktop::create_isolated_desktop(
            &box_id_hex,
            &owner_sid,
            target_session,
        )?)
    } else {
        None
    };
    let desktop_spec = isolated_desktop
        .as_ref()
        .map(|d| d.desktop_spec.as_str())
        .unwrap_or(r"WinSta0\Default");

    let pi = spawn_suspended(low_token, exe_path, args, cwd, desktop_spec)?;
    let _thread_guard = HandleGuard(pi.hThread);

    // Assign to Job Object before applying session-bound UI restrictions or resuming.
    // SAFETY: `job` and `pi.hProcess` are valid handles for the suspended process.
    let assigned = unsafe { AssignProcessToJobObject(job, pi.hProcess) };
    if assigned == 0 {
        let err = unsafe { GetLastError() };
        // SAFETY: Fail-closed termination before `ResumeThread`.
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(format!(
            "AssignProcessToJobObject failed: Win32 error {err}"
        ));
    }

    if let Err(e) = apply_job_ui_restrictions(job) {
        // SAFETY: Fail-closed termination before `ResumeThread`.
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(e);
    }

    let creation_time = query_process_creation_time(pi.hProcess)?;

    // Register with `holt.sys` BEFORE resuming thread. Fail closed on any error.
    if let Err(e) = driver.register_box(
        box_id,
        pi.dwProcessId,
        pi.dwThreadId,
        creation_time,
        compiled.network,
        compiled.tier,
        &box_root_nt,
        compiled.policy_blob(),
    ) {
        // SAFETY: Fail-closed termination before `ResumeThread` ever executes.
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(e);
    }

    // Push the verified gamepad HID allowlist (never keyboards, mice, or FIDO2)
    // before resuming the sandboxed process.
    let allowed_hid = crate::hid::enumerate_allowed_gamepads();
    let _ = driver.update_hid_allowlist(box_id, &allowed_hid);

    if let Some(shim_path) = install_shim_dll
        && let Err(e) = queue_install_shim_apc(pi.hProcess, pi.hThread, shim_path)
    {
        let _ = driver.unregister_box(box_id);
        // SAFETY: Fail-closed termination before `ResumeThread` on shim load error.
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(e);
    }

    // Resume suspended root process now that Ring 0 policy is active.
    // SAFETY: `pi.hThread` is the primary thread of the newly confined process.
    let resume_res = unsafe { ResumeThread(pi.hThread) };
    if resume_res == u32::MAX {
        let err = unsafe { GetLastError() };
        let _ = driver.unregister_box(box_id);
        // SAFETY: Terminate process on failed resume.
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(format!("ResumeThread failed: Win32 error {err}"));
    }

    hive_guard.0 = None;
    let active = ActiveBox {
        box_id,
        name: compiled.name,
        owner_sid,
        root_pid: pi.dwProcessId,
        job_handle: job,
        process_handle: pi.hProcess,
        _desktop: isolated_desktop,
    };

    if wait {
        // SAFETY: Waits on the valid process handle until the root exits.
        unsafe { WaitForSingleObject(active.process_handle, INFINITE) };
        let mut exit_code: u32 = 0;
        // SAFETY: Process has exited; querying its exit code.
        unsafe { GetExitCodeProcess(active.process_handle, &mut exit_code) };

        let stats = driver.query_stats(box_id).ok().map(|s| BoxStats {
            active_processes: s.active_processes,
            denied_opens: s.denied_opens,
            cow_promotions: s.cow_promotions,
            tombstone_count: s.tombstone_count,
            blocked_hid_opens: s.blocked_hid_opens,
            blocked_net_flows: s.blocked_net_flows,
        });

        let root_pid = active.root_pid;
        // Dropping `active` closes the Job Object (`KILL_ON_JOB_CLOSE`), instantly
        // tearing down any remaining descendants before unregistering from Ring 0.
        drop(active);
        let _ = driver.unregister_box(box_id);

        Ok(LaunchOutcome {
            active_box: None,
            box_id,
            root_pid,
            exit_code: Some(exit_code),
            stats,
        })
    } else {
        let root_pid = active.root_pid;
        Ok(LaunchOutcome {
            active_box: Some(active),
            box_id,
            root_pid,
            exit_code: None,
            stats: None,
        })
    }
}

/// Resolves the canonical Windows user SID and elevated administrator status for `caller_pid`.
pub fn resolve_caller_identity(
    caller_pid: u32,
) -> Result<crate::box_store::CallerIdentity, String> {
    // SAFETY: Opens caller process with query-limited access to inspect its token.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, caller_pid) };
    if proc_handle.is_null() {
        return Err(format!(
            "OpenProcess({caller_pid}) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let _proc_guard = HandleGuard(proc_handle);

    let mut raw_token: HANDLE = null_mut();
    // SAFETY: Valid process handle; requests query+duplicate rights for admin membership check.
    let ok =
        unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw_token) };
    if ok == 0 || raw_token.is_null() {
        return Err(format!("OpenProcessToken failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    let _tok_guard = HandleGuard(raw_token);

    let sid = lookup_token_sid_string(raw_token)?;
    let is_admin = sid.eq_ignore_ascii_case("S-1-5-18") || token_is_elevated_admin(raw_token);
    Ok(crate::box_store::CallerIdentity {
        pid: caller_pid,
        sid,
        is_admin,
    })
}

fn open_caller_token_and_identity(caller_pid: u32) -> Result<(HANDLE, String, String), String> {
    // SAFETY: Opens caller process with query-limited access to duplicate its token.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, caller_pid) };
    if proc_handle.is_null() {
        return Err(format!(
            "OpenProcess({caller_pid}) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let _proc_guard = HandleGuard(proc_handle);

    let mut raw_token: HANDLE = null_mut();
    // SAFETY: Valid process handle and access mask.
    let ok = unsafe {
        OpenProcessToken(
            proc_handle,
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
            &mut raw_token,
        )
    };
    if ok == 0 || raw_token.is_null() {
        return Err(format!("OpenProcessToken failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }

    let username = lookup_token_username(raw_token)?;
    let owner_sid = lookup_token_sid_string(raw_token)?;
    Ok((raw_token, username, owner_sid))
}

fn lookup_token_sid_string(token: HANDLE) -> Result<String, String> {
    let mut needed: u32 = 0;
    // SAFETY: Size query for `TokenUser`.
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err("GetTokenInformation(TokenUser) returned zero length".to_string());
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: Buffer allocated to exact `needed` size.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(format!(
            "GetTokenInformation(TokenUser) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    // SAFETY: `buf` holds a valid `TOKEN_USER` structure.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut wide_ptr: *mut u16 = null_mut();
    // SAFETY: Converts valid SID to heap UTF-16 string freed via `LocalFree`.
    if unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) } == 0 || wide_ptr.is_null() {
        return Err(format!(
            "ConvertSidToStringSidW failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let _guard = LocalMemGuard(wide_ptr.cast());
    let mut len = 0usize;
    // SAFETY: `wide_ptr` is NUL-terminated UTF-16 from `ConvertSidToStringSidW`.
    while unsafe { *wide_ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: Slice covers exact UTF-16 code units prior to NUL.
    let slice = unsafe { core::slice::from_raw_parts(wide_ptr, len) };
    Ok(String::from_utf16_lossy(slice))
}

fn token_is_elevated_admin(token: HANDLE) -> bool {
    let mut imp_token: HANDLE = null_mut();
    // SAFETY: `CheckTokenMembership` requires an impersonation token.
    if unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_QUERY | TOKEN_IMPERSONATE,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut imp_token,
        )
    } == 0
        || imp_token.is_null()
    {
        return false;
    }
    let _imp_guard = HandleGuard(imp_token);

    let admin_str = to_wide_nul("S-1-5-32-544");
    let mut admin_sid: *mut c_void = null_mut();
    // SAFETY: Valid SDDL SID string for `BUILTIN\Administrators`.
    if unsafe { ConvertStringSidToSidW(admin_str.as_ptr(), &mut admin_sid) } == 0
        || admin_sid.is_null()
    {
        return false;
    }
    let _sid_guard = LocalMemGuard(admin_sid);

    let mut is_member = 0i32;
    // SAFETY: Checks enabled `BUILTIN\Administrators` membership (false for UAC-filtered non-elevated tokens).
    unsafe { CheckTokenMembership(imp_token, admin_sid, &mut is_member) != 0 && is_member != 0 }
}

fn lookup_token_username(token: HANDLE) -> Result<String, String> {
    let mut needed: u32 = 0;
    // SAFETY: Size query for `TokenUser`.
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err("GetTokenInformation(TokenUser) returned zero length".to_string());
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: Buffer allocated to exact `needed` size.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetTokenInformation failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    // SAFETY: `buf` starts with a valid `TOKEN_USER` populated by `GetTokenInformation`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut name = [0u16; 256];
    let mut name_len = name.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut sid_use: i32 = 0;
    // SAFETY: Valid SID from `TokenUser` and properly sized UTF-16 output buffers.
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok == 0 {
        return Err(format!(
            "LookupAccountSidW failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(String::from_utf16_lossy(&name[..name_len as usize]))
}

fn create_low_il_restricted_token(
    caller_token: HANDLE,
    expected_user: &str,
) -> Result<HANDLE, String> {
    // Windows Session 0 Isolation blocks non-admin tokens from initializing Win32
    // against Session 0 WindowStations. When invoked from Session 0 (e.g. OpenSSH),
    // resolve the same user's active interactive console session token.
    let mut base_token = caller_token;
    let mut _console_guard: Option<HandleGuard> = None;
    let mut caller_session: u32 = 0;
    let mut sess_len: u32 = 0;
    // SAFETY: Queries `TokenSessionId` (4-byte u32) on caller token.
    if unsafe {
        GetTokenInformation(
            caller_token,
            TokenSessionId,
            (&mut caller_session as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut sess_len,
        )
    } != 0
        && caller_session == 0
    {
        // SAFETY: Kernel32 API returning active console session ID or 0xFFFFFFFF.
        let active = unsafe { WTSGetActiveConsoleSessionId() };
        if active == 0 || active == u32::MAX {
            return Err(format!(
                "cannot launch restricted sandbox from Session 0: no active interactive desktop session for '{expected_user}'"
            ));
        }
        let mut console_token: HANDLE = null_mut();
        // SAFETY: LocalSystem holds `SeTcbPrivilege` required by `WTSQueryUserToken`.
        if unsafe { WTSQueryUserToken(active, &mut console_token) } == 0 || console_token.is_null()
        {
            return Err(format!(
                "cannot launch restricted sandbox from Session 0: interactive desktop session {active} has no logged-in user '{expected_user}'"
            ));
        }
        let guard = HandleGuard(console_token);
        let console_user = lookup_token_username(console_token)?;
        if !console_user.eq_ignore_ascii_case(expected_user) {
            return Err(format!(
                "refusing cross-user session launch: caller is '{expected_user}', active console user is '{console_user}'"
            ));
        }
        base_token = console_token;
        _console_guard = Some(guard);
    }

    let mut primary_token: HANDLE = null_mut();
    // SAFETY: Duplicates base token as a primary token suitable for restriction.
    let ok = unsafe {
        DuplicateTokenEx(
            base_token,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            null(),
            SecurityIdentification,
            TokenPrimary,
            &mut primary_token,
        )
    };
    if ok == 0 || primary_token.is_null() {
        return Err(format!("DuplicateTokenEx failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    let _primary_guard = HandleGuard(primary_token);

    // Strip `BUILTIN\Administrators` (`S-1-5-32-544`) as deny-only and drop all privileges.
    let admin_sid_str = to_wide_nul("S-1-5-32-544");
    let mut admin_sid: *mut c_void = null_mut();
    // SAFETY: Valid SDDL SID string; freed via `LocalFree`.
    if unsafe { ConvertStringSidToSidW(admin_sid_str.as_ptr(), &mut admin_sid) } == 0 {
        return Err("ConvertStringSidToSidW(Administrators) failed".to_string());
    }
    let _admin_sid_guard = LocalMemGuard(admin_sid);

    let deny_sids = [SID_AND_ATTRIBUTES {
        Sid: admin_sid,
        Attributes: 0,
    }];
    let mut restricted: HANDLE = null_mut();
    // SAFETY: `primary_token` and `deny_sids` are valid; `DISABLE_MAX_PRIVILEGE`
    // strips `SeDebugPrivilege`, `SeChangeNotifyPrivilege`, and all other privileges.
    let ok = unsafe {
        CreateRestrictedToken(
            primary_token,
            DISABLE_MAX_PRIVILEGE,
            deny_sids.len() as u32,
            deny_sids.as_ptr(),
            0,
            null(),
            0,
            null(),
            &mut restricted,
        )
    };
    if ok == 0 || restricted.is_null() {
        return Err(format!(
            "CreateRestrictedToken failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    // Set mandatory integrity level to Low (`S-1-16-4096`).
    let low_sid_str = to_wide_nul("S-1-16-4096");
    let mut low_sid: *mut c_void = null_mut();
    // SAFETY: Valid SDDL Low-IL SID string; freed via `LocalFree`.
    if unsafe { ConvertStringSidToSidW(low_sid_str.as_ptr(), &mut low_sid) } == 0 {
        // SAFETY: Clean up created token on failure.
        unsafe { CloseHandle(restricted) };
        return Err("ConvertStringSidToSidW(Low-IL) failed".to_string());
    }
    let _low_sid_guard = LocalMemGuard(low_sid);

    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low_sid,
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    // SAFETY: Sets `TokenIntegrityLevel` on the owned restricted token.
    let ok = unsafe {
        SetTokenInformation(
            restricted,
            TokenIntegrityLevel,
            (&label as *const TOKEN_MANDATORY_LABEL).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        // SAFETY: Clean up created token on failure.
        unsafe { CloseHandle(restricted) };
        return Err(format!(
            "SetTokenInformation(TokenIntegrityLevel) failed: Win32 error {err}"
        ));
    }

    Ok(restricted)
}

fn create_job_object() -> Result<HANDLE, String> {
    // SAFETY: Creates an unnamed local Job Object.
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err(format!("CreateJobObjectW failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }

    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: Valid Job Object handle and matching `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(job) };
        return Err(format!("SetInformationJobObject(Extended) failed: {err}"));
    }

    Ok(job)
}

fn apply_job_ui_restrictions(job: HANDLE) -> Result<(), String> {
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_HANDLES,
    };
    // SAFETY: Valid Job Object handle already bound to the target session.
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        let err = unsafe { GetLastError() };
        return Err(format!("SetInformationJobObject(UI) failed: {err}"));
    }
    Ok(())
}

fn spawn_suspended(
    token: HANDLE,
    exe_path: &str,
    args: &[String],
    cwd: Option<&str>,
    desktop_spec: &str,
) -> Result<PROCESS_INFORMATION, String> {
    let mut attr_size: usize = 0;
    // SAFETY: Queries required byte size for a 1-attribute thread attribute list.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size) };
    let mut attr_buf = vec![0u8; attr_size.max(64)];
    let attr_list = attr_buf.as_mut_ptr().cast();

    // SAFETY: Initializes attribute list inside properly sized `attr_buf`.
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        return Err("InitializeProcThreadAttributeList failed".to_string());
    }

    let mut mitigation_policy: u64 =
        PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON
            | PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
            | PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;

    // SAFETY: `mitigation_policy` remains live on the stack until after `CreateProcessAsUserW`.
    if unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            (&mut mitigation_policy as *mut u64).cast(),
            size_of::<u64>(),
            null_mut(),
            null_mut(),
        )
    } == 0
    {
        unsafe { DeleteProcThreadAttributeList(attr_list) };
        return Err("UpdateProcThreadAttribute(MITIGATION_POLICY) failed".to_string());
    }

    let mut desktop = to_wide_nul(desktop_spec);
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    si.lpAttributeList = attr_list;

    let app_wide = to_wide_nul(exe_path);
    let mut cmdline = build_command_line(exe_path, args);
    let cwd_wide = cwd.map(to_wide_nul);
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    // SAFETY: Valid restricted primary token, NUL-terminated UTF-16 paths, and
    // initialized `STARTUPINFOEXW`. Process is created `CREATE_SUSPENDED`.
    let ok = unsafe {
        CreateProcessAsUserW(
            token,
            app_wide.as_ptr(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
            null(),
            cwd_wide.as_ref().map_or(null(), |v| v.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        )
    };
    let err = if ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    // SAFETY: Attribute list is no longer needed after `CreateProcessAsUserW` returns.
    unsafe { DeleteProcThreadAttributeList(attr_list) };

    if ok == 0 {
        return Err(format!(
            "CreateProcessAsUserW({exe_path}) failed: Win32 error {err}"
        ));
    }
    Ok(pi)
}

fn query_process_creation_time(process: HANDLE) -> Result<u64, String> {
    let mut ctime: FILETIME = unsafe { zeroed() };
    let mut etime: FILETIME = unsafe { zeroed() };
    let mut ktime: FILETIME = unsafe { zeroed() };
    let mut utime: FILETIME = unsafe { zeroed() };
    // SAFETY: `process` is a valid process handle.
    if unsafe { GetProcessTimes(process, &mut ctime, &mut etime, &mut ktime, &mut utime) } == 0 {
        return Err(format!("GetProcessTimes failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(((ctime.dwHighDateTime as u64) << 32) | (ctime.dwLowDateTime as u64))
}

fn build_expansion_context(username: &str) -> Result<ExpansionContext, String> {
    let mut drive_map = BTreeMap::new();
    for letter in 'A'..='Z' {
        let dos = to_wide_nul(&format!("{letter}:"));
        let mut target = [0u16; 512];
        // SAFETY: Valid NUL-terminated DOS drive name and UTF-16 output buffer.
        let len =
            unsafe { QueryDosDeviceW(dos.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if len > 0 {
            let first_nul = target.iter().position(|&c| c == 0).unwrap_or(len as usize);
            let nt_dev = String::from_utf16_lossy(&target[..first_nul]);
            if nt_dev.starts_with(r"\Device\") {
                drive_map.insert(letter, nt_dev);
            }
        }
    }
    let c_vol = drive_map
        .get(&'C')
        .cloned()
        .ok_or_else(|| "could not resolve C: to an NT device path".to_string())?;
    let mut ctx = ExpansionContext::standard_windows(username, &c_vol);
    ctx.drive_map = drive_map;
    Ok(ctx)
}

fn build_command_line(exe_path: &str, args: &[String]) -> Vec<u16> {
    let mut cmd = format!("\"{exe_path}\"");
    for arg in args {
        cmd.push(' ');
        if arg.contains([' ', '\t', '"']) {
            cmd.push('"');
            cmd.push_str(&arg.replace('"', r#"\""#));
            cmd.push('"');
        } else {
            cmd.push_str(arg);
        }
    }
    to_wide_nul(&cmd)
}

fn prepare_box_delta_dirs(box_id_hex: &str, owner_sid: &str) -> Result<(), String> {
    // Parent `C:\HoltBoxes` allows traverse for authenticated users (`RX`); per-box
    // directories are scoped strictly to `SYSTEM`, `Administrators`, and `owner_sid`
    // so other local users cannot inspect or mutate another user's sandbox state.
    create_dir_with_sddl(
        r"C:\HoltBoxes",
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;;GRGX;;;AU)",
    )?;
    let box_dir = format!(r"C:\HoltBoxes\{box_id_hex}");
    let owner_low_rw_sddl =
        format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;{owner_sid})S:(ML;OICI;NW;;;LW)");
    let owner_ro_sddl = format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;{owner_sid})");
    create_dir_with_sddl(&box_dir, &owner_ro_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\FS"), &owner_low_rw_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\Portal"), &owner_ro_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\Portal\In"), &owner_ro_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\Portal\Out"), &owner_low_rw_sddl)?;
    write_locked_owner_sid(&box_dir, owner_sid)?;
    Ok(())
}

/// Writes `owner.sid` protected by a `SYSTEM`/`Administrators`-only DACL so neither
/// the sandbox nor another unprivileged user can spoof box ownership.
fn write_locked_owner_sid(box_dir: &str, owner_sid: &str) -> Result<(), String> {
    let path = format!(r"{box_dir}\{}", crate::box_store::OWNER_SID_FILE);
    std::fs::write(&path, owner_sid).map_err(|e| format!("failed writing {path}: {e}"))?;

    let sddl = to_wide_nul("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    let mut sd: *mut c_void = null_mut();
    // SAFETY: Converts static SDDL string into a security descriptor freed by `LocalMemGuard`.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW({path}) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let _sd_guard = LocalMemGuard(sd);

    let mut dacl_present = 0i32;
    let mut dacl_defaulted = 0i32;
    let mut dacl = null_mut();
    // SAFETY: Extracts DACL pointer owned by `sd`.
    if unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
        == 0
        || dacl_present == 0
    {
        return Err(format!(
            "GetSecurityDescriptorDacl({path}) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let mut path_w = to_wide_nul(&path);
    // SAFETY: Applies protected SYSTEM/Admin-only DACL on `owner.sid`.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "SetNamedSecurityInfoW({path}) failed: Win32 error {rc}"
        ));
    }
    Ok(())
}

pub(crate) fn create_dir_with_sddl(path: &str, sddl: &str) -> Result<(), String> {
    const ERROR_ALREADY_EXISTS: u32 = 183;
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
    {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed for {path}: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let _sd_guard = LocalMemGuard(sd);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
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

fn queue_install_shim_apc(
    process_handle: HANDLE,
    thread_handle: HANDLE,
    shim_dll_path: &Path,
) -> Result<(), String> {
    let dll_wide = to_wide_nul(&shim_dll_path.to_string_lossy());
    let byte_len = dll_wide.len() * size_of::<u16>();

    // SAFETY: Allocates RW-only (non-executable) memory in the suspended installer
    // process to hold the NUL-terminated UTF-16 path to `holt-shim.dll`.
    let remote = unsafe {
        VirtualAllocEx(
            process_handle,
            null_mut(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return Err(format!("VirtualAllocEx failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }

    let mut written = 0usize;
    // SAFETY: Writes exact `byte_len` UTF-16 path into the remote RW allocation.
    let ok = unsafe {
        WriteProcessMemory(
            process_handle,
            remote,
            dll_wide.as_ptr().cast(),
            byte_len,
            &mut written,
        )
    };
    if ok == 0 || written != byte_len {
        return Err(format!(
            "WriteProcessMemory failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let k32 = to_wide_nul("kernel32.dll");
    // SAFETY: `kernel32.dll` is mapped at identical base across x64 processes in a boot session.
    let hmod = unsafe { GetModuleHandleW(k32.as_ptr()) };
    if hmod.is_null() {
        return Err("GetModuleHandleW(kernel32.dll) failed".to_string());
    }
    // SAFETY: Resolves `LoadLibraryW` entrypoint in `kernel32.dll`.
    let load_lib = unsafe { GetProcAddress(hmod, c"LoadLibraryW".as_ptr().cast::<u8>()) };
    let Some(load_lib_fn) = load_lib else {
        return Err("GetProcAddress(LoadLibraryW) failed".to_string());
    };

    // SAFETY: `LoadLibraryW` takes one `LPCWSTR` argument, matching `PAPCFUNC(ULONG_PTR)`;
    // the APC executes inside `LdrInitializeThunk` before the installer entrypoint runs.
    let apc: unsafe extern "system" fn(usize) = unsafe { core::mem::transmute(load_lib_fn) };
    let queued = unsafe { QueueUserAPC(Some(apc), thread_handle, remote as usize) };
    if queued == 0 {
        return Err(format!("QueueUserAPC failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(())
}

fn query_token_session_id(token: HANDLE) -> Result<u32, String> {
    let mut sess: u32 = 0;
    let mut needed: u32 = 0;
    // SAFETY: Queries 4-byte `TokenSessionId` on valid primary token handle.
    if unsafe {
        GetTokenInformation(
            token,
            TokenSessionId,
            (&mut sess as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(format!(
            "GetTokenInformation(TokenSessionId) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(sess)
}

fn generate_box_id(caller_pid: u32) -> [u8; 16] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = BOX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut id = [0u8; 16];
    id[0..8].copy_from_slice(&nanos.to_le_bytes());
    id[8..12].copy_from_slice(&caller_pid.to_le_bytes());
    id[12..16].copy_from_slice(&(seq as u32).to_le_bytes());
    id
}

struct HiveMountGuard(Option<String>);
impl Drop for HiveMountGuard {
    fn drop(&mut self) {
        if let Some(hex) = self.0.take() {
            let _ = crate::reg_hive::unmount_box_hive(&hex);
        }
    }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Owned Win32 handle.
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct LocalMemGuard(*mut c_void);
impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by `ConvertStringSidToSidW` and freed via `LocalFree`.
            unsafe { LocalFree(self.0) };
        }
    }
}

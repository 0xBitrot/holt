//! Pipe-impersonated caller identity resolution, Low-IL restricted tokens,
//! and AppContainer profile/token management.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx, FreeSid,
    GetTokenInformation, LookupAccountSidW, SID_AND_ATTRIBUTES, SecurityIdentification,
    SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TOKEN_USER, TokenImpersonation, TokenIntegrityLevel, TokenPrimary, TokenSessionId, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn WTSGetActiveConsoleSessionId() -> u32;
}

#[link(name = "wtsapi32")]
unsafe extern "system" {
    fn WTSQueryUserToken(session_id: u32, ph_token: *mut HANDLE) -> i32;
}

#[link(name = "userenv")]
unsafe extern "system" {
    fn GetUserProfileDirectoryW(token: HANDLE, profile_dir: *mut u16, size: *mut u32) -> i32;
}

use crate::box_store::CallerIdentity;
use crate::driver::to_wide_nul;
use crate::security::{HandleGuard, LocalMemGuard, PipeImpersonationGuard};

const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
const HRESULT_ERROR_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;

/// Owned per-box Windows AppContainer profile and SID, deleted when the box
/// exits or fails during launch.
pub struct AppContainerProfileGuard {
    profile_name: String,
    sid: *mut c_void,
}

// SAFETY: AppContainer SIDs and profile names are process-global identifiers
// safe to move across threads and free from any thread via `FreeSid`.
unsafe impl Send for AppContainerProfileGuard {}

impl AppContainerProfileGuard {
    pub fn create(box_id_hex: &str) -> Result<Self, String> {
        let profile_name = format!("holt.box.{box_id_hex}");
        let name_w = to_wide_nul(&profile_name);
        let disp_w = to_wide_nul("Holt Sandbox AppContainer");
        let desc_w = to_wide_nul("Per-box isolated AppContainer profile");

        let mut sid: *mut c_void = null_mut();
        // SAFETY: Valid NUL-terminated UTF-16 profile metadata; zero capabilities.
        let mut hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                disp_w.as_ptr(),
                desc_w.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr == HRESULT_ERROR_ALREADY_EXISTS {
            // SAFETY: Derives SID for an existing profile name if leftover from a crash.
            hr = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
        }
        if hr < 0 || sid.is_null() {
            return Err(format!(
                "CreateAppContainerProfile({profile_name}) failed: HRESULT 0x{:08X}",
                hr as u32
            ));
        }
        Ok(Self { profile_name, sid })
    }

    pub fn sid_ptr(&self) -> *mut c_void {
        self.sid
    }

    pub fn sid_string(&self) -> Result<String, String> {
        sid_ptr_to_string(self.sid)
    }
}

impl Drop for AppContainerProfileGuard {
    fn drop(&mut self) {
        if !self.sid.is_null() {
            // SAFETY: Allocated by `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`.
            unsafe { FreeSid(self.sid) };
            self.sid = null_mut();
        }
        let name_w = to_wide_nul(&self.profile_name);
        // SAFETY: Cleans up per-box AppContainer profile registration.
        unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
    }
}

/// Resolves the canonical Windows user SID and elevated administrator status
/// directly from the connected named pipe's impersonated client token,
/// avoiding PID-reuse TOCTOU races.
pub(crate) fn resolve_caller_identity_from_pipe(
    pipe: HANDLE,
    caller_pid: u32,
) -> Result<CallerIdentity, String> {
    let raw_token = open_pipe_client_token(pipe, TOKEN_QUERY | TOKEN_DUPLICATE)?;
    let _tok_guard = HandleGuard(raw_token);

    let sid = lookup_token_sid_string(raw_token)?;
    let is_admin = sid.eq_ignore_ascii_case("S-1-5-18") || token_is_elevated_admin(raw_token);
    Ok(CallerIdentity {
        pid: caller_pid,
        sid,
        is_admin,
    })
}

/// Opens the connected named pipe client's token via `ImpersonateNamedPipeClient`
/// + `OpenThreadToken` and returns `(token_handle, username, owner_sid)`.
pub(crate) fn open_caller_token_from_pipe(
    pipe: HANDLE,
) -> Result<(HANDLE, String, String), String> {
    let raw_token = open_pipe_client_token(pipe, TOKEN_DUPLICATE | TOKEN_QUERY)?;
    let tok_guard = HandleGuard(raw_token);

    let username = lookup_token_username(raw_token)?;
    let owner_sid = lookup_token_sid_string(raw_token)?;
    std::mem::forget(tok_guard);
    Ok((raw_token, username, owner_sid))
}

/// Returns the profile folder Windows recorded for the token's user, such as
/// `C:\Users\alice.CORP`. The folder name is chosen when the profile is first
/// created and often differs from the account name, so it must be looked up
/// rather than derived. `None` when the user has no drive-rooted profile.
pub(crate) fn lookup_token_profile_dir(token: HANDLE) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: `token` carries `TOKEN_QUERY`; `buf` holds `len` UTF-16 units.
    if unsafe { GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let dir = String::from_utf16(&buf[..end]).ok()?;
    let bytes = dir.as_bytes();
    let drive_rooted =
        bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    drive_rooted.then_some(dir)
}

fn open_pipe_client_token(pipe: HANDLE, access: u32) -> Result<HANDLE, String> {
    let _imp = PipeImpersonationGuard::begin(pipe)?;
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: Worker thread is currently impersonating the connected pipe client;
    // `OpenAsSelf = 1` evaluates access under `LocalSystem`.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), access, 1, &mut raw_token) };
    if ok == 0 || raw_token.is_null() {
        return Err(format!("OpenThreadToken failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(raw_token)
}

fn query_token_user(token: HANDLE) -> Result<Vec<u8>, String> {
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
    Ok(buf)
}

fn sid_ptr_to_string(sid: *mut c_void) -> Result<String, String> {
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

pub(crate) fn lookup_token_sid_string(token: HANDLE) -> Result<String, String> {
    let buf = query_token_user(token)?;
    // SAFETY: `buf` holds a valid `TOKEN_USER` structure.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    sid_ptr_to_string(sid)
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
    let buf = query_token_user(token)?;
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

/// Duplicates the caller's token as a primary token, resolving the active
/// interactive console session's token when invoked from Session 0.
///
/// If no console user is logged in and `require_interactive` is `false`,
/// falls back to `caller_token` (Session 0); if a console user *is* logged
/// in with a different SID, always fails closed.
pub(crate) fn duplicate_primary_user_token(
    caller_token: HANDLE,
    expected_sid: &str,
    expected_user: &str,
    require_interactive: bool,
) -> Result<HANDLE, String> {
    let mut base_token = caller_token;
    let mut _console_guard: Option<HandleGuard> = None;
    let caller_session = query_token_session_id(caller_token).unwrap_or(u32::MAX);
    if caller_session == 0 {
        // SAFETY: Kernel32 API returning active console session ID or 0xFFFFFFFF.
        let active = unsafe { WTSGetActiveConsoleSessionId() };
        let mut console_token: HANDLE = null_mut();
        let got_console = active != 0
            && active != u32::MAX
            // SAFETY: LocalSystem holds `SeTcbPrivilege` required by `WTSQueryUserToken`.
            && unsafe { WTSQueryUserToken(active, &mut console_token) } != 0
            && !console_token.is_null();

        if got_console {
            let guard = HandleGuard(console_token);
            let console_sid = lookup_token_sid_string(console_token)?;
            if !console_sid.eq_ignore_ascii_case(expected_sid) {
                return Err(format!(
                    "refusing cross-user session launch: caller SID is '{expected_sid}', active console SID is '{console_sid}'"
                ));
            }
            base_token = console_token;
            _console_guard = Some(guard);
        } else if require_interactive {
            return Err(format!(
                "cannot launch secure-desktop sandbox from Session 0: no active interactive desktop session for '{expected_user}'"
            ));
        }
    }

    let mut primary_token: HANDLE = null_mut();
    // SAFETY: Duplicates base token as a primary token.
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
    Ok(primary_token)
}

pub(crate) fn create_low_il_restricted_token(
    caller_token: HANDLE,
    expected_sid: &str,
    expected_user: &str,
    require_interactive: bool,
) -> Result<HANDLE, String> {
    let primary_token = duplicate_primary_user_token(
        caller_token,
        expected_sid,
        expected_user,
        require_interactive,
    )?;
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

pub(crate) fn query_token_session_id(token: HANDLE) -> Result<u32, String> {
    let mut sess: u32 = 0;
    let mut needed: u32 = 0;
    // SAFETY: Queries 4-byte `TokenSessionId` on valid token handle.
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

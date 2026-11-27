//! Tier 2 isolated Win32 desktop (`CreateDesktopW`) management for
//! `tier = "secure-desktop"` profiles.
//!
//! Creates a dedicated desktop (`WinSta0\HoltDesk_<prefix>`) inside the target
//! interactive console session so host windows, input hooks, and screen capture
//! are isolated across the Win32 desktop boundary. When invoked from Session 0
//! (`LocalSystem` service), spawns a lightweight Session-N `LocalSystem` holder
//! (`holt-svc.exe --desktop-host ...`) to create and hold the desktop inside the
//! interactive session's `WinSta0`.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, SECURITY_ATTRIBUTES, SecurityIdentification,
    SetTokenInformation, TOKEN_ALL_ACCESS, TokenPrimary, TokenSessionId,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, GetProcessWindowStation, HDESK, OpenWindowStationW,
    SetProcessWindowStation,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateEventW, CreateProcessAsUserW, EVENT_ALL_ACCESS, GetCurrentProcess,
    INFINITE, OpenEventW, OpenProcessToken, PROCESS_INFORMATION, STARTUPINFOW, SetEvent,
    TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
};

use crate::driver::to_wide_nul;

const WINSTA_ALL_ACCESS: u32 = 0x000F_037F;
const DESKTOP_ALL_ACCESS: u32 = 0x000F_01FF;

/// Owned isolated desktop handle (local `HDESK` or Session-N holder process)
/// closed automatically when its `ActiveBox` drops.
pub struct IsolatedDesktop {
    pub desktop_spec: String,
    local_handle: HDESK,
    stop_event: HANDLE,
    holder_process: HANDLE,
}

// SAFETY: Windows kernel handles are process-global values safe to transfer across threads.
unsafe impl Send for IsolatedDesktop {}

impl Drop for IsolatedDesktop {
    fn drop(&mut self) {
        if !self.local_handle.is_null() {
            // SAFETY: Closes owned `HDESK`.
            unsafe { CloseDesktop(self.local_handle) };
        }
        if !self.stop_event.is_null() && self.stop_event != INVALID_HANDLE_VALUE {
            // SAFETY: Signals the Session-N desktop holder to close its `HDESK` and exit.
            unsafe {
                SetEvent(self.stop_event);
                CloseHandle(self.stop_event);
            }
        }
        if !self.holder_process.is_null() && self.holder_process != INVALID_HANDLE_VALUE {
            // SAFETY: Waits briefly for clean exit, then terminates if stuck and closes handle.
            unsafe {
                if WaitForSingleObject(self.holder_process, 1500) != WAIT_OBJECT_0 {
                    TerminateProcess(self.holder_process, 0);
                }
                CloseHandle(self.holder_process);
            }
        }
    }
}

/// Entrypoint for `holt-svc.exe --desktop-host <desk> <owner_sid> <ready_event> <stop_event>`.
pub fn run_desktop_host(
    desk_name: &str,
    owner_sid: &str,
    ready_event_name: &str,
    stop_event_name: &str,
) -> Result<(), String> {
    let hdesk = create_desktop_in_current_session(desk_name, owner_sid)?;

    let ready_w = to_wide_nul(ready_event_name);
    let stop_w = to_wide_nul(stop_event_name);
    // SAFETY: Opens named synchronization events created by the parent service.
    let ready_ev = unsafe { OpenEventW(EVENT_ALL_ACCESS, 0, ready_w.as_ptr()) };
    let stop_ev = unsafe { OpenEventW(EVENT_ALL_ACCESS, 0, stop_w.as_ptr()) };

    if !ready_ev.is_null() {
        // SAFETY: Signals parent that the isolated desktop is live.
        unsafe {
            SetEvent(ready_ev);
            CloseHandle(ready_ev);
        }
    }
    if !stop_ev.is_null() {
        // SAFETY: Blocks with zero CPU until the sandbox exits and parent signals teardown.
        unsafe {
            WaitForSingleObject(stop_ev, INFINITE);
            CloseHandle(stop_ev);
        }
    }
    // SAFETY: Closes owned desktop handle on teardown.
    unsafe { CloseDesktop(hdesk) };
    Ok(())
}

/// Creates a dedicated desktop `HoltDesk_<prefix>` inside `target_session`'s `WinSta0`
/// scoped to `owner_sid`.
pub fn create_isolated_desktop(
    box_id_hex: &str,
    owner_sid: &str,
    target_session: u32,
) -> Result<IsolatedDesktop, String> {
    let prefix = &box_id_hex[..12.min(box_id_hex.len())];
    let desk_name = format!("HoltDesk_{prefix}");
    let desktop_spec = format!(r"WinSta0\{desk_name}");

    let my_session = current_process_session_id()?;
    if my_session == target_session {
        let hdesk = create_desktop_in_current_session(&desk_name, owner_sid)?;
        return Ok(IsolatedDesktop {
            desktop_spec,
            local_handle: hdesk,
            stop_event: null_mut(),
            holder_process: null_mut(),
        });
    }

    // Spawn a Session-N LocalSystem desktop holder so `CreateDesktopW` binds to
    // the interactive session's `WinSta0` rather than Session 0.
    let ready_name = format!(r"Global\HoltDeskReady_{prefix}");
    let stop_name = format!(r"Global\HoltDeskStop_{prefix}");
    let ready_w = to_wide_nul(&ready_name);
    let stop_w = to_wide_nul(&stop_name);

    // SAFETY: Creates manual-reset synchronization events owned by LocalSystem.
    let ready_ev = unsafe { CreateEventW(null(), 1, 0, ready_w.as_ptr()) };
    if ready_ev.is_null() {
        return Err(format!(
            "CreateEventW(ready) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let stop_ev = unsafe { CreateEventW(null(), 1, 0, stop_w.as_ptr()) };
    if stop_ev.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(ready_ev) };
        return Err(format!("CreateEventW(stop) failed: Win32 error {err}"));
    }

    let holder_proc = match spawn_session_desktop_holder(
        target_session,
        &desk_name,
        owner_sid,
        &ready_name,
        &stop_name,
    ) {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                CloseHandle(ready_ev);
                CloseHandle(stop_ev);
            }
            return Err(e);
        }
    };

    let handles = [ready_ev, holder_proc];
    // SAFETY: Waits for either desktop readiness or premature holder exit (5s timeout).
    let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 5000) };
    unsafe { CloseHandle(ready_ev) };

    if wait != WAIT_OBJECT_0 {
        unsafe {
            SetEvent(stop_ev);
            CloseHandle(stop_ev);
            TerminateProcess(holder_proc, 1);
            CloseHandle(holder_proc);
        }
        return Err(format!(
            "isolated desktop holder in session {target_session} did not become ready (wait={wait})"
        ));
    }

    Ok(IsolatedDesktop {
        desktop_spec,
        local_handle: null_mut(),
        stop_event: stop_ev,
        holder_process: holder_proc,
    })
}

fn create_desktop_in_current_session(desk_name: &str, owner_sid: &str) -> Result<HDESK, String> {
    let winsta0 = to_wide_nul("WinSta0");
    // SAFETY: Queries current process WindowStation so we can restore it after creation.
    let prev_winsta = unsafe { GetProcessWindowStation() };
    // SAFETY: Opens `WinSta0` in the current session.
    let interactive_winsta = unsafe { OpenWindowStationW(winsta0.as_ptr(), 0, WINSTA_ALL_ACCESS) };
    let switched = if !interactive_winsta.is_null() {
        // SAFETY: Attaches process to `WinSta0` for desktop creation.
        unsafe { SetProcessWindowStation(interactive_winsta) != 0 }
    } else {
        false
    };

    let sddl = to_wide_nul(&format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner_sid})S:(ML;;NW;;;LW)"
    ));
    let mut sd: *mut c_void = null_mut();
    // SAFETY: Converts static SDDL string into a security descriptor freed via `LocalFree`.
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    let sa = if sd_ok != 0 && !sd.is_null() {
        Some(SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        })
    } else {
        None
    };

    let desk_wide = to_wide_nul(desk_name);
    // SAFETY: Creates isolated desktop inside the session's `WinSta0`.
    let hdesk = unsafe {
        CreateDesktopW(
            desk_wide.as_ptr(),
            null(),
            null(),
            0,
            DESKTOP_ALL_ACCESS,
            sa.as_ref().map_or(null(), |s| s as *const _),
        )
    };
    let create_err = unsafe { GetLastError() };

    if !sd.is_null() {
        // SAFETY: Frees SDDL security descriptor.
        unsafe { LocalFree(sd) };
    }
    if switched && !prev_winsta.is_null() {
        // SAFETY: Restores prior WindowStation.
        unsafe { SetProcessWindowStation(prev_winsta) };
    }

    if hdesk.is_null() {
        return Err(format!(
            "CreateDesktopW({desk_name}) failed: Win32 error {create_err}"
        ));
    }
    Ok(hdesk)
}

fn spawn_session_desktop_holder(
    target_session: u32,
    desk_name: &str,
    owner_sid: &str,
    ready_name: &str,
    stop_name: &str,
) -> Result<HANDLE, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("failed resolving holt-svc path: {e}"))?;
    let exe_str = exe.to_string_lossy().into_owned();

    let mut my_token: HANDLE = null_mut();
    // SAFETY: Opens current `LocalSystem` process token to duplicate into `target_session`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut my_token) } == 0 {
        return Err(format!(
            "OpenProcessToken(self) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let mut sess_token: HANDLE = null_mut();
    // SAFETY: Duplicates primary `LocalSystem` token so we can assign `TokenSessionId`.
    let dup_ok = unsafe {
        DuplicateTokenEx(
            my_token,
            TOKEN_ALL_ACCESS,
            null(),
            SecurityIdentification,
            TokenPrimary,
            &mut sess_token,
        )
    };
    unsafe { CloseHandle(my_token) };
    if dup_ok == 0 || sess_token.is_null() {
        return Err(format!(
            "DuplicateTokenEx(self) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    // SAFETY: `LocalSystem` holds `SeTcbPrivilege` required to target `target_session`.
    if unsafe {
        SetTokenInformation(
            sess_token,
            TokenSessionId,
            (&target_session as *const u32).cast(),
            size_of::<u32>() as u32,
        )
    } == 0
    {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(sess_token) };
        return Err(format!(
            "SetTokenInformation(TokenSessionId={target_session}) failed: Win32 error {err}"
        ));
    }

    let app_w = to_wide_nul(&exe_str);
    let mut cmd_w = to_wide_nul(&format!(
        "\"{exe_str}\" --desktop-host \"{desk_name}\" \"{owner_sid}\" \"{ready_name}\" \"{stop_name}\""
    ));
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    // SAFETY: Spawns our own `holt-svc.exe` as a Session-N desktop holder.
    let ok = unsafe {
        CreateProcessAsUserW(
            sess_token,
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    let err = unsafe { GetLastError() };
    unsafe { CloseHandle(sess_token) };
    if ok == 0 {
        return Err(format!(
            "CreateProcessAsUserW(desktop-host) failed: Win32 error {err}"
        ));
    }
    unsafe { CloseHandle(pi.hThread) };
    Ok(pi.hProcess)
}

fn current_process_session_id() -> Result<u32, String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: Queries current process token session ID.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) } == 0 {
        return Err(format!(
            "OpenProcessToken(self) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let mut sess = 0u32;
    let mut needed = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenSessionId,
            (&mut sess as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(format!(
            "GetTokenInformation(TokenSessionId) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(sess)
}

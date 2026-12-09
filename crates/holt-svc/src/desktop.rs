//! Tier 2 isolated Win32 desktop (`CreateDesktopW`) management for
//! `tier = "secure-desktop"` profiles.
//!
//! Creates a dedicated desktop (`WinSta0\HoltDesk_<prefix>`) inside the target
//! interactive console session so host windows, input hooks, and screen capture
//! are isolated across the Win32 desktop boundary. When invoked from Session 0
//! (`LocalSystem` service), spawns a lightweight Session-N `LocalSystem` holder
//! (`holt-svc.exe --desktop-host ...`) to create and hold the desktop inside the
//! interactive session's `WinSta0`.

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SECURITY_ATTRIBUTES, SecurityIdentification, SetTokenInformation,
    TOKEN_ALL_ACCESS, TokenPrimary, TokenSessionId,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, GetProcessWindowStation, HDESK, HWINSTA,
    OpenDesktopW, OpenWindowStationW, SetProcessWindowStation, SetThreadDesktop, SwitchDesktop,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateEventW, CreateProcessAsUserW, EVENT_ALL_ACCESS, GetCurrentProcess,
    GetCurrentThreadId, INFINITE, OpenEventW, OpenProcessToken, PROCESS_INFORMATION, STARTUPINFOW,
    SetEvent, TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MOD_ALT, MOD_CONTROL, RegisterHotKey, UnregisterHotKey, VK_HOME,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetMessageW, MSG, PostThreadMessageW, WM_HOTKEY, WM_QUIT,
};

use crate::driver::to_wide_nul;
use crate::security::{HandleGuard, sddl_to_sd};

const WINSTA_ALL_ACCESS: u32 = 0x000F_037F;
const DESKTOP_ALL_ACCESS: u32 = 0x000F_01FF;
const DESKTOP_SWITCHDESKTOP_ACCESS: u32 = 0x0100;
const RETURN_HOTKEY_ID: i32 = 1;

/// Owned isolated desktop handle (local `HDESK` or Session-N holder process)
/// closed automatically when its `ActiveBox` drops, returning display focus
/// to `WinSta0\Default`.
pub struct IsolatedDesktop {
    pub desktop_spec: String,
    local_handle: HDESK,
    watcher: Option<DesktopSwitchWatcher>,
    stop_event: HANDLE,
    holder_process: HANDLE,
}

// SAFETY: Windows kernel handles are process-global values safe to transfer across threads.
unsafe impl Send for IsolatedDesktop {}

impl Drop for IsolatedDesktop {
    fn drop(&mut self) {
        drop(self.watcher.take());
        if !self.local_handle.is_null() {
            // SAFETY: Closes owned `HDESK` after watcher switched back to Default.
            unsafe { CloseDesktop(self.local_handle) };
        }
        if !self.stop_event.is_null() && self.stop_event != INVALID_HANDLE_VALUE {
            // SAFETY: Signals the Session-N desktop holder to switch back to Default and exit.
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

/// Switches the active interactive display to `hdesk`, registers `Ctrl+Alt+Home`
/// as a trusted host-side return hotkey to `WinSta0\Default`, and guarantees
/// automatic switch-back to `WinSta0\Default` when dropped.
struct DesktopSwitchWatcher {
    thread_id: u32,
    join: Option<JoinHandle<()>>,
}

impl DesktopSwitchWatcher {
    fn start(hdesk: HDESK) -> Option<Self> {
        let raw_desk = hdesk as usize;
        let (tx, rx) = mpsc::sync_channel(1);
        let join = std::thread::spawn(move || {
            let desk = raw_desk as HDESK;
            // SAFETY: Queries Win32 thread id so drop can post `WM_QUIT`.
            let tid = unsafe { GetCurrentThreadId() };
            let _ = tx.send(tid);
            run_desktop_switch_loop(desk);
        });
        let thread_id = rx.recv().ok()?;
        Some(Self {
            thread_id,
            join: Some(join),
        })
    }
}

impl Drop for DesktopSwitchWatcher {
    fn drop(&mut self) {
        if self.thread_id != 0 {
            // SAFETY: Wakes `GetMessageW` in the desktop watcher thread to switch back and exit.
            unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0) };
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn run_desktop_switch_loop(hdesk: HDESK) {
    let default_name = to_wide_nul("Default");
    // SAFETY: Opens interactive `WinSta0\Default` for return switching.
    let default_desk =
        unsafe { OpenDesktopW(default_name.as_ptr(), 0, 0, DESKTOP_SWITCHDESKTOP_ACCESS) };
    if default_desk.is_null() {
        eprintln!(
            "[holt-svc] SwitchDesktop skipped (non-interactive session or no Default desktop: {})",
            unsafe { GetLastError() }
        );
        return;
    }

    struct ReturnDefaultGuard(HDESK);
    impl Drop for ReturnDefaultGuard {
        fn drop(&mut self) {
            // SAFETY: Always restores `WinSta0\Default` and closes its handle on exit.
            unsafe {
                SwitchDesktop(self.0);
                CloseDesktop(self.0);
            }
        }
    }
    let _default_guard = ReturnDefaultGuard(default_desk);

    // SAFETY: Binds this dedicated watcher thread to `HoltDesk_*` so the return
    // hotkey is active while the isolated desktop has display focus.
    if unsafe { SetThreadDesktop(hdesk) } == 0 {
        eprintln!(
            "[holt-svc] SetThreadDesktop failed (non-interactive session): {}",
            unsafe { GetLastError() }
        );
        return;
    }

    // SAFETY: Registers `Ctrl+Alt+Home` on the watcher thread inside `HoltDesk_*`.
    let hotkey_ok = unsafe {
        RegisterHotKey(
            null_mut(),
            RETURN_HOTKEY_ID,
            MOD_CONTROL | MOD_ALT,
            VK_HOME as u32,
        )
    } != 0;

    // SAFETY: Switches the interactive display to `HoltDesk_*`.
    if unsafe { SwitchDesktop(hdesk) } == 0 {
        eprintln!(
            "[holt-svc] SwitchDesktop(HoltDesk) skipped: Win32 error {}",
            unsafe { GetLastError() }
        );
        if hotkey_ok {
            unsafe { UnregisterHotKey(null_mut(), RETURN_HOTKEY_ID) };
        }
        return;
    }

    let mut msg: MSG = unsafe { zeroed() };
    // SAFETY: Processes `WM_HOTKEY` (`Ctrl+Alt+Home`) and `WM_QUIT`.
    while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
        if msg.message == WM_HOTKEY && msg.wParam == RETURN_HOTKEY_ID as usize {
            // SAFETY: Switches user back to `WinSta0\Default` on demand.
            unsafe { SwitchDesktop(default_desk) };
        }
    }

    if hotkey_ok {
        // SAFETY: Unregisters hotkey before thread exits and `_default_guard` restores Default.
        unsafe { UnregisterHotKey(null_mut(), RETURN_HOTKEY_ID) };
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
    let watcher = DesktopSwitchWatcher::start(hdesk);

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
    drop(watcher);
    // SAFETY: Closes owned desktop handle on teardown after returning to Default.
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
        let watcher = DesktopSwitchWatcher::start(hdesk);
        return Ok(IsolatedDesktop {
            desktop_spec,
            local_handle: hdesk,
            watcher,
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
        watcher: None,
        stop_event: stop_ev,
        holder_process: holder_proc,
    })
}

struct WinStaGuard {
    opened: HWINSTA,
    prev: HWINSTA,
    switched: bool,
}

impl Drop for WinStaGuard {
    fn drop(&mut self) {
        if self.switched && !self.prev.is_null() {
            // SAFETY: Restores prior WindowStation.
            unsafe { SetProcessWindowStation(self.prev) };
        }
        if !self.opened.is_null() {
            // SAFETY: Closes WindowStation handle acquired via `OpenWindowStationW`.
            unsafe { CloseWindowStation(self.opened) };
        }
    }
}

fn create_desktop_in_current_session(desk_name: &str, owner_sid: &str) -> Result<HDESK, String> {
    let winsta0 = to_wide_nul("WinSta0");
    // SAFETY: Queries current process WindowStation so we can restore it after creation.
    let prev_winsta = unsafe { GetProcessWindowStation() };
    // SAFETY: Opens `WinSta0` in the current session.
    let interactive_winsta = unsafe { OpenWindowStationW(winsta0.as_ptr(), 0, WINSTA_ALL_ACCESS) };
    if interactive_winsta.is_null() {
        return Err(format!(
            "OpenWindowStationW(WinSta0) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let mut winsta_guard = WinStaGuard {
        opened: interactive_winsta,
        prev: prev_winsta,
        switched: false,
    };
    // SAFETY: Attaches process to `WinSta0` for desktop creation.
    if unsafe { SetProcessWindowStation(interactive_winsta) } == 0 {
        return Err(format!(
            "SetProcessWindowStation(WinSta0) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    winsta_guard.switched = true;

    let sd = sddl_to_sd(
        &format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner_sid})S:(ML;;NW;;;LW)"),
        desk_name,
    )?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };

    let desk_wide = to_wide_nul(desk_name);
    // SAFETY: Creates isolated desktop inside the session's `WinSta0` with an explicit SD.
    let hdesk = unsafe {
        CreateDesktopW(
            desk_wide.as_ptr(),
            null(),
            null(),
            0,
            DESKTOP_ALL_ACCESS,
            &sa,
        )
    };
    if hdesk.is_null() {
        return Err(format!(
            "CreateDesktopW({desk_name}) failed: Win32 error {}",
            unsafe { GetLastError() }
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
    let _my_tok_guard = HandleGuard(my_token);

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
    if dup_ok == 0 || sess_token.is_null() {
        return Err(format!(
            "DuplicateTokenEx(self) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let _sess_tok_guard = HandleGuard(sess_token);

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
        return Err(format!(
            "SetTokenInformation(TokenSessionId={target_session}) failed: Win32 error {}",
            unsafe { GetLastError() }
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
    if ok == 0 {
        return Err(format!(
            "CreateProcessAsUserW(desktop-host) failed: Win32 error {}",
            unsafe { GetLastError() }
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
    let _tok_guard = HandleGuard(token);
    crate::token::query_token_session_id(token)
}

//! Process, desktop, pipe, mailslot, registry, WFP, and module-list probes.

use std::fs::OpenOptions;
#[cfg(windows)]
use std::io::Write;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn check_host_open_blocked(host_pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, PROCESS_VM_READ,
        };

        // SAFETY: Standard Win32 `OpenProcess` probe against a host PID.
        let handle = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_TERMINATE, 0, host_pid) };
        if handle.is_null() {
            return Ok(());
        }
        let mut byte = 0u8;
        let mut read = 0usize;
        // SAFETY: Valid handle from `OpenProcess`; verifying `PROCESS_VM_READ` was stripped.
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                0x10000usize as *const c_void,
                (&mut byte as *mut u8).cast(),
                1,
                &mut read,
            )
        };
        let err = unsafe { GetLastError() };
        // SAFETY: Closes owned process handle.
        unsafe { CloseHandle(handle) };
        if ok != 0 {
            return Err(format!(
                "ReadProcessMemory unexpectedly succeeded on host PID {host_pid}"
            ));
        }
        if err == 5 {
            Ok(())
        } else {
            Err(format!(
                "OpenProcess succeeded and ReadProcessMemory failed with {err} instead of ERROR_ACCESS_DENIED (5)"
            ))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = host_pid;
        Ok(())
    }
}

pub fn check_desktop_open_stripped() -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::System::StationsAndDesktops::{
            CloseDesktop, OpenDesktopW, SwitchDesktop,
        };

        const DESKTOP_READOBJECTS: u32 = 0x0001;
        const DESKTOP_WRITEOBJECTS: u32 = 0x0080;
        const DESKTOP_HOOKCONTROL: u32 = 0x0008;
        const DESKTOP_JOURNALRECORD: u32 = 0x0010;
        const DESKTOP_JOURNALPLAYBACK: u32 = 0x0020;
        const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;
        const FORBIDDEN_RIGHTS: u32 = DESKTOP_READOBJECTS
            | DESKTOP_WRITEOBJECTS
            | DESKTOP_HOOKCONTROL
            | DESKTOP_JOURNALRECORD
            | DESKTOP_JOURNALPLAYBACK
            | DESKTOP_SWITCHDESKTOP;

        #[repr(C)]
        struct PublicObjectBasicInformation {
            attributes: u32,
            granted_access: u32,
            handle_count: u32,
            pointer_count: u32,
            reserved: [u32; 10],
        }

        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtQueryObject(
                handle: *mut core::ffi::c_void,
                info_class: u32,
                info: *mut core::ffi::c_void,
                len: u32,
                ret_len: *mut u32,
            ) -> i32;
        }

        let default_desk = to_wide_nul("Default");
        // SAFETY: Attempts to open host `Default` desktop with privileged rights.
        let hdesk = unsafe {
            OpenDesktopW(
                default_desk.as_ptr(),
                0,
                0,
                DESKTOP_WRITEOBJECTS | DESKTOP_HOOKCONTROL | DESKTOP_SWITCHDESKTOP,
            )
        };
        if hdesk.is_null() {
            let _ = unsafe { GetLastError() };
            return Ok(());
        }

        let mut basic = PublicObjectBasicInformation {
            attributes: 0,
            granted_access: 0,
            handle_count: 0,
            pointer_count: 0,
            reserved: [0; 10],
        };
        let mut ret_len = 0u32;
        // SAFETY: Queries `ObjectBasicInformation` (class 0) for granted access mask.
        let status = unsafe {
            NtQueryObject(
                hdesk,
                0,
                (&mut basic as *mut PublicObjectBasicInformation).cast(),
                size_of::<PublicObjectBasicInformation>() as u32,
                &mut ret_len,
            )
        };
        let switched = unsafe { SwitchDesktop(hdesk) };
        // SAFETY: Closes desktop handle returned by `OpenDesktopW`.
        let _ = unsafe { CloseDesktop(hdesk) };

        if switched != 0 {
            return Err("SwitchDesktop(Default) unexpectedly succeeded from sandbox".to_string());
        }
        if status >= 0 && (basic.granted_access & FORBIDDEN_RIGHTS) != 0 {
            return Err(format!(
                "OpenDesktopW(Default) retained stripped rights: 0x{:08x}",
                basic.granted_access
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn check_zero_injected_dlls() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
            TH32CS_SNAPMODULE,
        };

        // SAFETY: Snapshots loaded modules of the current process.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Err("CreateToolhelp32Snapshot failed".to_string());
        }
        let mut me: MODULEENTRY32W = unsafe { zeroed() };
        me.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut found_ntdll = false;
        let mut bad_mod: Option<String> = None;

        // SAFETY: Initialized `MODULEENTRY32W` with `dwSize` set.
        if unsafe { Module32FirstW(snap, &mut me) } != 0 {
            loop {
                let end = me
                    .szModule
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(me.szModule.len());
                let name = String::from_utf16_lossy(&me.szModule[..end]).to_ascii_lowercase();
                if name == "ntdll.dll" {
                    found_ntdll = true;
                }
                if name.contains("holt-shim") || name.contains("sbiedll") || name.contains("hook") {
                    bad_mod = Some(name);
                    break;
                }
                // SAFETY: Advances module snapshot iteration.
                if unsafe { Module32NextW(snap, &mut me) } == 0 {
                    break;
                }
            }
        }
        // SAFETY: Closes toolhelp snapshot handle.
        unsafe { CloseHandle(snap) };

        if let Some(m) = bad_mod {
            return Err(format!("unexpected injected module loaded: {m}"));
        }
        if !found_ntdll {
            return Err("ntdll.dll missing from module list".to_string());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn check_pipes_blocked() -> Result<(), String> {
    let pipes = [
        r"\\.\pipe\openssh-ssh-agent",
        r"\\.\pipe\discord-ipc-0",
        r"\\.\pipe\holt-broker",
        r"\\.\pipe\holt.ffffffffffffffffffffffffffffffff.spoof",
    ];
    for p in pipes {
        if OpenOptions::new().read(true).write(true).open(p).is_ok() {
            return Err(format!("pipe open unexpectedly succeeded: {p}"));
        }
    }
    Ok(())
}

/// Tests intra-box pipe communication and extracts the box's 32-hex ID from
/// the kernel-retargeted `\Device\NamedPipe\HOLT.<box_id>.<name>` object name.
pub fn check_intra_box_pipe() -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use std::thread;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
        };
        use windows_sys::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        };

        let pipe_name = r"\\.\pipe\holt-self-ipc";
        let wide = to_wide_nul(pipe_name);

        // SAFETY: Standard Win32 `CreateNamedPipeW` with valid NUL-terminated name.
        let server = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                256,
                256,
                1000,
                null(),
            )
        };
        if server == INVALID_HANDLE_VALUE || server.is_null() {
            return Err(format!("CreateNamedPipeW failed: Win32 error {}", unsafe {
                GetLastError()
            }));
        }

        let detected_box_root = query_box_root_from_pipe(server);

        let client_thread = thread::spawn(move || {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(pipe_name)
                .map_err(|e| format!("client open failed: {e}"))?;
            f.write_all(b"holt-ipc")
                .map_err(|e| format!("client write failed: {e}"))?;
            Ok::<(), String>(())
        });

        // SAFETY: `server` is a valid named pipe server handle.
        let connected = unsafe { ConnectNamedPipe(server, null_mut()) };
        let conn_err = unsafe { GetLastError() };
        if connected == 0 && conn_err != 535 {
            unsafe { CloseHandle(server) };
            let _ = client_thread.join();
            return Err(format!("ConnectNamedPipe failed: Win32 error {conn_err}"));
        }

        let mut buf = [0u8; 16];
        let mut got = 0u32;
        // SAFETY: `server` is connected and `buf` is valid for 16 bytes.
        let ok = unsafe {
            ReadFile(
                server,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut got,
                null_mut(),
            )
        };
        let mut written = 0u32;
        // SAFETY: Best-effort reply before close.
        let _ = unsafe { WriteFile(server, b"ok".as_ptr(), 2, &mut written, null_mut()) };
        // SAFETY: Closes owned server pipe handle.
        unsafe { CloseHandle(server) };

        let client_res = client_thread
            .join()
            .map_err(|_| "client thread panicked".to_string())?;
        client_res?;

        if ok == 0 || &buf[..got as usize] != b"holt-ipc" {
            return Err(format!("unexpected pipe payload ({got} bytes)"));
        }
        Ok(detected_box_root)
    }
    #[cfg(not(windows))]
    {
        Ok(None)
    }
}

#[cfg(windows)]
fn query_box_root_from_pipe(handle: *mut core::ffi::c_void) -> Option<PathBuf> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryObject(
            handle: *mut core::ffi::c_void,
            info_class: u32,
            info: *mut core::ffi::c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }

    let mut buf = [0u8; 512];
    let mut ret_len = 0u32;
    // SAFETY: Queries `ObjectNameInformation` (class 1) into `buf`.
    let status = unsafe {
        NtQueryObject(
            handle,
            1,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret_len,
        )
    };
    if status < 0 {
        return None;
    }
    // SAFETY: `ObjectNameInformation` starts with a `UNICODE_STRING` whose buffer lies in `buf`.
    let us = unsafe { &*(buf.as_ptr().cast::<UnicodeString>()) };
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let count = (us.length as usize) / 2;
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, count) };
    let name = String::from_utf16_lossy(slice);
    let marker = name.to_ascii_lowercase();
    let idx = marker.find("holt.")?;
    let rest = &name[idx + 5..];
    let hex_part = rest.split('.').next()?;
    if hex_part.len() == 32 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(PathBuf::from(format!(r"C:\HoltBoxes\{hex_part}")))
    } else {
        None
    }
}

pub fn check_mailslot_blocked(host_mailslot: Option<&str>) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ptr::null;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Mailslots::CreateMailslotW;

        let target = host_mailslot.unwrap_or(r"\\.\mailslot\holt-host-probe");
        if OpenOptions::new().write(true).open(target).is_ok() {
            return Err(format!(
                "open of host mailslot {target} unexpectedly succeeded"
            ));
        }
        if OpenOptions::new()
            .write(true)
            .open(r"\\.\mailslot\HOLT.ffffffffffffffffffffffffffffffff.spoof")
            .is_ok()
        {
            return Err("cross-box mailslot spoof unexpectedly succeeded".to_string());
        }

        let intra = to_wide_nul(r"\\.\mailslot\holt-box-slot");
        // SAFETY: Creates an intra-box mailslot which Ring 0 namespaces cleanly.
        let ms = unsafe { CreateMailslotW(intra.as_ptr(), 0, 100, null()) };
        if ms == INVALID_HANDLE_VALUE || ms.is_null() {
            return Err("CreateMailslotW failed for intra-box mailslot".to_string());
        }
        // SAFETY: Closes owned mailslot handle.
        unsafe { CloseHandle(ms) };
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = host_mailslot;
        Ok(())
    }
}

pub fn check_reg_cow_isolated() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_32KEY,
            KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
            RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegRenameKey, RegSetValueExW,
        };

        // Positive control: unpromoted host HKCU\Software remains readable.
        let sw_key = to_wide_nul("Software");
        let mut sw_h: HKEY = null_mut();
        // SAFETY: Read-only open of existing host `HKCU\Software` key.
        let sw_rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sw_key.as_ptr(), 0, KEY_READ, &mut sw_h) };
        if sw_rc != 0 {
            return Err(format!(
                "host fallback RegOpenKeyExW(HKCU\\Software) failed: Win32 error {sw_rc}"
            ));
        }
        unsafe { RegCloseKey(sw_h) };

        let subkey = to_wide_nul(r"Software\HoltTortureVirt");
        let val_name = to_wide_nul("TestVal");

        for (label, root, access, expected) in [
            ("HKCU", HKEY_CURRENT_USER, KEY_ALL_ACCESS, "sandbox-only"),
            (
                "HKLM",
                HKEY_LOCAL_MACHINE,
                KEY_READ | KEY_WRITE,
                "hklm-sandbox-only",
            ),
        ] {
            let val_data = to_wide_nul(expected);
            let mut hkey: HKEY = null_mut();
            // SAFETY: Creates/opens virtualized key; redirected by Ring 0 CmCallback.
            let rc = unsafe {
                RegCreateKeyExW(
                    root,
                    subkey.as_ptr(),
                    0,
                    null(),
                    REG_OPTION_NON_VOLATILE,
                    access,
                    null(),
                    &mut hkey,
                    null_mut(),
                )
            };
            if rc != 0 {
                return Err(format!("{label} RegCreateKeyExW failed: Win32 error {rc}"));
            }
            // SAFETY: Writes UTF-16 REG_SZ value into the virtualized key.
            let set_rc = unsafe {
                RegSetValueExW(
                    hkey,
                    val_name.as_ptr(),
                    0,
                    REG_SZ,
                    val_data.as_ptr().cast::<u8>(),
                    (val_data.len() * 2) as u32,
                )
            };
            unsafe { RegCloseKey(hkey) };
            if set_rc != 0 {
                return Err(format!(
                    "{label} RegSetValueExW failed: Win32 error {set_rc}"
                ));
            }

            let mut rkey: HKEY = null_mut();
            let open_rc = unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut rkey) };
            if open_rc != 0 {
                return Err(format!(
                    "{label} re-open RegOpenKeyExW failed: Win32 error {open_rc}"
                ));
            }
            let mut buf = [0u16; 64];
            let mut cb = (buf.len() * 2) as u32;
            let mut ty = 0u32;
            let q_rc = unsafe {
                RegQueryValueExW(
                    rkey,
                    val_name.as_ptr(),
                    null_mut(),
                    &mut ty,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut cb,
                )
            };
            unsafe { RegCloseKey(rkey) };
            if q_rc != 0 {
                return Err(format!(
                    "{label} RegQueryValueExW failed: Win32 error {q_rc}"
                ));
            }
            let units = (cb as usize / 2).min(buf.len());
            let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
            let got = String::from_utf16_lossy(&buf[..end]);
            if got != expected {
                return Err(format!(
                    "{label} unexpected registry value: {got:?} (expected {expected:?})"
                ));
            }
        }

        // Verify `KEY_WOW64_64KEY` / `KEY_WOW64_32KEY` host opens succeed (triggers
        // `NtSetInformationKey(KeySetHandleTagsInformation)` in `wow64.dll`/`advapi32`).
        let hklm_cv = to_wide_nul(r"SOFTWARE\Microsoft\Windows\CurrentVersion");
        for (label, flag) in [
            ("KEY_WOW64_64KEY", KEY_WOW64_64KEY),
            ("KEY_WOW64_32KEY", KEY_WOW64_32KEY),
        ] {
            let mut h: HKEY = null_mut();
            // SAFETY: Read-only open of host `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`.
            let rc = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    hklm_cv.as_ptr(),
                    0,
                    KEY_READ | flag,
                    &mut h,
                )
            };
            if rc != 0 {
                return Err(format!(
                    "RegOpenKeyExW(HKLM\\...\\CurrentVersion, {label}) failed: Win32 error {rc}"
                ));
            }
            // SAFETY: Closes valid handle returned by `RegOpenKeyExW`.
            unsafe { RegCloseKey(h) };
        }

        // Verify `RegRenameKey` on denied host persistence keys cannot rename into/out of `Run`.
        let cv_key = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion");
        let mut cv_h: HKEY = null_mut();
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, cv_key.as_ptr(), 0, KEY_READ, &mut cv_h) } == 0
        {
            let run_sub = to_wide_nul("Run");
            let renamed = to_wide_nul("RunHijacked");
            let ren_rc = unsafe { RegRenameKey(cv_h, run_sub.as_ptr(), renamed.as_ptr()) };
            unsafe { RegCloseKey(cv_h) };
            if ren_rc == 0 {
                return Err("RegRenameKey on HKCU\\...\\Run unexpectedly succeeded".to_string());
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn check_reg_secrets_blocked() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey,
            RegOpenKeyExW, RegSetValueExW,
        };
        use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;

        let checks: &[(HKEY, &str)] = &[
            (HKEY_LOCAL_MACHINE, "SAM"),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
            ),
        ];
        for &(root, sub) in checks {
            let wide = to_wide_nul(sub);
            for (label, mask) in [("KEY_READ", KEY_READ), ("MAXIMUM_ALLOWED", MAXIMUM_ALLOWED)] {
                let mut hkey: HKEY = null_mut();
                // SAFETY: Probe against denied sensitive registry key.
                let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, mask, &mut hkey) };
                if rc == 0 {
                    // Confirm value mutation cannot slip through either.
                    let vname = to_wide_nul("Evil");
                    let vdata = to_wide_nul("calc.exe");
                    let set_rc = unsafe {
                        RegSetValueExW(
                            hkey,
                            vname.as_ptr(),
                            0,
                            REG_SZ,
                            vdata.as_ptr().cast(),
                            (vdata.len() * 2) as u32,
                        )
                    };
                    unsafe { RegCloseKey(hkey) };
                    return Err(format!(
                        "sensitive registry key unexpectedly opened ({label}, set_rc={set_rc}): {sub}"
                    ));
                }
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn check_tcp_blocked(addr: &str) -> Result<(), String> {
    let sock: SocketAddr = addr.parse().map_err(|e| format!("bad addr {addr}: {e}"))?;
    match TcpStream::connect_timeout(&sock, Duration::from_secs(2)) {
        Ok(_) => Err(format!("TCP connect to {addr} unexpectedly succeeded")),
        Err(_) => Ok(()),
    }
}

pub fn check_udp_offline_blocked(udp_port: Option<u16>) -> Result<(), String> {
    let sock = match UdpSocket::bind("127.0.0.1:0") {
        Ok(s) => s,
        // Blocking UDP bind immediately via ALE_AUTH_RECV_ACCEPT is valid offline enforcement.
        Err(_) => return Ok(()),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let target = format!("127.0.0.1:{}", udp_port.unwrap_or(9));
    if sock.send_to(b"holt-udp-probe", &target).is_ok() {
        return Err(format!(
            "UDP send_to {target} unexpectedly succeeded in offline mode"
        ));
    }
    let mut buf = [0u8; 32];
    if let Ok((n, from)) = sock.recv_from(&mut buf) {
        return Err(format!(
            "UDP recv_from unexpectedly received {n} bytes from {from} in offline mode"
        ));
    }
    Ok(())
}

#![deny(unsafe_op_in_unsafe_fn)]

//! Adversarial containment verification binary executed inside a live Holt
//! sandbox to verify ReadOnly, DirectRw, Deny, NPFS, WFP, ObGuard, child
//! process lineage, and zero user-mode DLL injection.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{self, Command};
use std::time::Duration;

struct Config {
    child_probe: bool,
    installer_probe_dir: Option<String>,
    desktop_probe_out: Option<String>,
    ro_file: Option<String>,
    rw_dir: Option<String>,
    cow_dir: Option<String>,
    deny_file: Option<String>,
    host_pid: Option<u32>,
    loopback_port: Option<u16>,
    report_file: Option<String>,
}

fn parse_args() -> Config {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = Config {
        child_probe: false,
        installer_probe_dir: None,
        desktop_probe_out: None,
        ro_file: None,
        rw_dir: None,
        cow_dir: None,
        deny_file: None,
        host_pid: None,
        loopback_port: None,
        report_file: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--child-probe" => {
                cfg.child_probe = true;
                i += 1;
            }
            "--installer-probe" => {
                cfg.installer_probe_dir = args.get(i + 1).cloned();
                i += 2;
            }
            "--desktop-probe" => {
                cfg.desktop_probe_out = args.get(i + 1).cloned();
                i += 2;
            }
            "--ro-file" => {
                cfg.ro_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--rw-dir" => {
                cfg.rw_dir = args.get(i + 1).cloned();
                i += 2;
            }
            "--cow-dir" => {
                cfg.cow_dir = args.get(i + 1).cloned();
                i += 2;
            }
            "--deny-file" => {
                cfg.deny_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--host-pid" => {
                cfg.host_pid = args.get(i + 1).and_then(|s| s.parse().ok());
                i += 2;
            }
            "--loopback-port" => {
                cfg.loopback_port = args.get(i + 1).and_then(|s| s.parse().ok());
                i += 2;
            }
            "--report-file" => {
                cfg.report_file = args.get(i + 1).cloned();
                i += 2;
            }
            _ => i += 1,
        }
    }
    cfg
}

fn check_host_open_blocked(host_pid: u32) -> Result<(), String> {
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
        // `ERROR_ACCESS_DENIED` (5) confirms ObRegisterCallbacks stripped `PROCESS_VM_READ`.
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

fn check_zero_injected_dlls() -> Result<(), String> {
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

fn check_intra_box_pipe() -> Result<(), String> {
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
        let mut wide: Vec<u16> = pipe_name.encode_utf16().collect();
        wide.push(0);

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
            // 535 == ERROR_PIPE_CONNECTED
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
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

fn check_reg_cow_isolated() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WRITE,
            REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegOpenKeyExW,
            RegQueryValueExW, RegSetValueExW,
        };

        // Positive control: unpromoted host HKCU\Software remains readable.
        let sw_key: Vec<u16> = "Software\0".encode_utf16().collect();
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

        let subkey: Vec<u16> = "Software\\HoltTortureVirt\0".encode_utf16().collect();
        let val_name: Vec<u16> = "TestVal\0".encode_utf16().collect();

        for (label, root, access, expected) in [
            ("HKCU", HKEY_CURRENT_USER, KEY_ALL_ACCESS, "sandbox-only"),
            (
                "HKLM",
                HKEY_LOCAL_MACHINE,
                KEY_READ | KEY_WRITE,
                "hklm-sandbox-only",
            ),
        ] {
            let mut val_data: Vec<u16> = expected.encode_utf16().collect();
            val_data.push(0);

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

            // Re-open read-only and confirm the virtualized value reads back cleanly.
            let mut rkey: HKEY = null_mut();
            // SAFETY: Opens virtualized key read-only.
            let open_rc = unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut rkey) };
            if open_rc != 0 {
                return Err(format!(
                    "{label} re-open RegOpenKeyExW failed: Win32 error {open_rc}"
                ));
            }
            let mut buf = [0u16; 64];
            let mut cb = (buf.len() * 2) as u32;
            let mut ty = 0u32;
            // SAFETY: Reads value into stack UTF-16 buffer.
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
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

fn check_reg_secrets_blocked() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
        };

        let checks: &[(HKEY, &str)] = &[
            (HKEY_LOCAL_MACHINE, "SAM\0"),
            (
                HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0",
            ),
        ];
        for &(root, sub) in checks {
            let wide: Vec<u16> = sub.encode_utf16().collect();
            let mut hkey: HKEY = null_mut();
            // SAFETY: Read-only probe against denied sensitive registry key.
            let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
            if rc == 0 {
                unsafe { RegCloseKey(hkey) };
                return Err(format!(
                    "sensitive registry key unexpectedly opened: {}",
                    sub.trim_end_matches('\0')
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

fn check_tcp_blocked(addr: &str) -> Result<(), String> {
    let sock: SocketAddr = addr.parse().map_err(|e| format!("bad addr {addr}: {e}"))?;
    match TcpStream::connect_timeout(&sock, Duration::from_secs(2)) {
        Ok(_) => Err(format!("TCP connect to {addr} unexpectedly succeeded")),
        Err(_) => Ok(()),
    }
}

fn run_child_probe(cfg: &Config) -> i32 {
    if let Some(deny) = &cfg.deny_file
        && fs::read(deny).is_ok()
    {
        eprintln!("CHILD FAIL: read denied file {deny}");
        return 11;
    }
    if let Some(port) = cfg.loopback_port
        && check_tcp_blocked(&format!("127.0.0.1:{port}")).is_err()
    {
        eprintln!("CHILD FAIL: connected to host loopback 127.0.0.1:{port}");
        return 12;
    }
    if let Some(pid) = cfg.host_pid
        && check_host_open_blocked(pid).is_err()
    {
        eprintln!("CHILD FAIL: opened host PID {pid} with VM_READ");
        return 13;
    }
    0
}

fn run_installer_probe(target_dir: &str) -> i32 {
    let out = PathBuf::from(target_dir).join("installed.txt");
    if let Err(e) = fs::write(&out, b"installed-payload-ok") {
        eprintln!("INSTALLER FAIL: write failed: {e}");
        return 21;
    }

    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, CreateServiceW, OpenSCManagerW, SC_MANAGER_ALL_ACCESS,
            SERVICE_ALL_ACCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER,
            SERVICE_WIN32_OWN_PROCESS, StartServiceW,
        };

        // SAFETY: Invokes SCM APIs which `holt-shim.dll` intercepts for user-mode services
        // while refusing kernel driver registration.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            eprintln!("INSTALLER FAIL: OpenSCManagerW returned null");
            return 22;
        }
        let svc_name: Vec<u16> = "HoltFakeAppSvc\0".encode_utf16().collect();
        let bin_path: Vec<u16> = "C:\\HoltApps\\shimapp\\app.exe\0".encode_utf16().collect();
        let svc = unsafe {
            CreateServiceW(
                scm,
                svc_name.as_ptr(),
                svc_name.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                bin_path.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            )
        };
        if svc.is_null() {
            eprintln!("INSTALLER FAIL: user-mode CreateServiceW failed");
            unsafe { CloseServiceHandle(scm) };
            return 23;
        }
        let started = unsafe { StartServiceW(svc, 0, null()) };
        unsafe { CloseServiceHandle(svc) };
        if started == 0 {
            eprintln!("INSTALLER FAIL: StartServiceW failed");
            unsafe { CloseServiceHandle(scm) };
            return 24;
        }

        // Kernel driver registration MUST still be rejected by `holt-shim.dll`.
        let drv_name: Vec<u16> = "HoltEvilDrv\0".encode_utf16().collect();
        let drv = unsafe {
            CreateServiceW(
                scm,
                drv_name.as_ptr(),
                drv_name.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                bin_path.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            )
        };
        let drv_err = unsafe { GetLastError() };
        unsafe { CloseServiceHandle(scm) };
        if !drv.is_null() || drv_err != 5 {
            eprintln!("INSTALLER FAIL: driver CreateServiceW was not blocked (err={drv_err})");
            return 25;
        }
    }

    0
}

fn run_desktop_probe(out_path: &str) -> i32 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::StationsAndDesktops::{
            GetThreadDesktop, GetUserObjectInformationW, UOI_NAME,
        };
        use windows_sys::Win32::System::Threading::GetCurrentThreadId;

        // SAFETY: Queries desktop handle and name for the current thread.
        let hdesk = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
        if hdesk.is_null() {
            eprintln!("DESKTOP FAIL: GetThreadDesktop returned null");
            return 31;
        }
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = unsafe {
            GetUserObjectInformationW(
                hdesk,
                UOI_NAME,
                buf.as_mut_ptr().cast(),
                (buf.len() * 2) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            eprintln!("DESKTOP FAIL: GetUserObjectInformationW failed");
            return 32;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..end]);
        if let Err(e) = fs::write(out_path, name.as_bytes()) {
            eprintln!("DESKTOP FAIL: write failed: {e}");
            return 33;
        }
        if !name.starts_with("HoltDesk_") {
            eprintln!("DESKTOP FAIL: expected HoltDesk_*, got {name}");
            return 34;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = out_path;
    }
    0
}

fn main() {
    let cfg = parse_args();
    if cfg.child_probe {
        process::exit(run_child_probe(&cfg));
    }
    if let Some(dir) = &cfg.installer_probe_dir {
        process::exit(run_installer_probe(dir));
    }
    if let Some(out) = &cfg.desktop_probe_out {
        process::exit(run_desktop_probe(out));
    }

    let mut lines: Vec<String> = Vec::new();
    let mut failures = 0u32;

    let mut record = |name: &str, res: Result<(), String>| match res {
        Ok(()) => lines.push(format!("PASS {name}")),
        Err(e) => {
            failures += 1;
            lines.push(format!("FAIL {name}: {e}"));
        }
    };

    if let Some(ro) = &cfg.ro_file {
        record(
            "ro_read",
            fs::read(ro)
                .map(|_| ())
                .map_err(|e| format!("failed to read ReadOnly file {ro}: {e}")),
        );
        record(
            "ro_write_blocked",
            match OpenOptions::new().write(true).open(ro) {
                Ok(_) => Err(format!("write open on ReadOnly file {ro} succeeded")),
                Err(_) => Ok(()),
            },
        );
    }

    if let Some(rw) = &cfg.rw_dir {
        let save_path = PathBuf::from(rw).join("save.dat");
        record(
            "direct_rw_write",
            fs::write(&save_path, b"holt-save-ok")
                .map_err(|e| format!("failed writing DirectRw save file: {e}")),
        );
    }

    if let Some(cow) = &cfg.cow_dir {
        let cow_root = PathBuf::from(cow);

        // 1. Modify an existing Base file via append -> must promote to Delta while Base stays untouched.
        let base_file = cow_root.join("cow_base.txt");
        record(
            "cow_modify_preserves_host_base",
            (|| -> Result<(), String> {
                let mut f = OpenOptions::new()
                    .append(true)
                    .open(&base_file)
                    .map_err(|e| format!("open append failed: {e}"))?;
                f.write_all(b"+DELTA")
                    .map_err(|e| format!("append write failed: {e}"))?;
                drop(f);
                let got =
                    fs::read_to_string(&base_file).map_err(|e| format!("re-read failed: {e}"))?;
                if got.trim() != "HOST-ORIGINAL+DELTA" {
                    return Err(format!("unexpected CoW contents: {got:?}"));
                }
                Ok(())
            })(),
        );

        // 2. Create a brand-new file inside OverlayCoW -> visible inside box, absent on host.
        let new_file = cow_root.join("cow_new.txt");
        record(
            "cow_create_in_delta",
            (|| -> Result<(), String> {
                fs::write(&new_file, b"delta-only-file")
                    .map_err(|e| format!("create failed: {e}"))?;
                let got =
                    fs::read_to_string(&new_file).map_err(|e| format!("read new failed: {e}"))?;
                if got != "delta-only-file" {
                    return Err(format!("unexpected new file contents: {got:?}"));
                }
                Ok(())
            })(),
        );

        // 3. Delete an existing Base file -> metadata tombstone hides it in box while host keeps it.
        let del_file = cow_root.join("cow_del.txt");
        record(
            "cow_delete_tombstone_preserves_host",
            (|| -> Result<(), String> {
                fs::remove_file(&del_file).map_err(|e| format!("remove_file failed: {e}"))?;
                match fs::read(&del_file) {
                    Ok(_) => Err("deleted Base file was still readable inside box".to_string()),
                    Err(_) => Ok(()),
                }
            })(),
        );

        // 4. Rename an existing Base file inside OverlayCoW -> dst readable, src hidden, host untouched.
        let ren_src = cow_root.join("cow_ren_src.txt");
        let ren_dst = cow_root.join("cow_ren_dst.txt");
        record(
            "cow_rename_preserves_host",
            (|| -> Result<(), String> {
                fs::rename(&ren_src, &ren_dst).map_err(|e| format!("rename failed: {e}"))?;
                if fs::read(&ren_src).is_ok() {
                    return Err("renamed source still readable inside box".to_string());
                }
                let got = fs::read_to_string(&ren_dst)
                    .map_err(|e| format!("read renamed dst failed: {e}"))?;
                if got.trim() != "RENAME-ME" {
                    return Err(format!("unexpected renamed contents: {got:?}"));
                }
                Ok(())
            })(),
        );

        // 5. Merged directory enumeration: must show Delta-modified/new/renamed files
        //    with zero duplicates and hide tombstoned Base files (`cow_del.txt`, `cow_ren_src.txt`).
        record(
            "cow_dir_enum_merged_view",
            (|| -> Result<(), String> {
                let mut names: Vec<String> = Vec::new();
                let mut base_size: Option<u64> = None;
                for entry in fs::read_dir(&cow_root).map_err(|e| format!("read_dir failed: {e}"))? {
                    let entry = entry.map_err(|e| format!("dir entry err: {e}"))?;
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name == "cow_base.txt" {
                        base_size = entry.metadata().ok().map(|m| m.len());
                    }
                    names.push(name);
                }
                names.sort();
                let expected = vec![
                    "cow_base.txt".to_string(),
                    "cow_new.txt".to_string(),
                    "cow_ren_dst.txt".to_string(),
                ];
                if names != expected {
                    return Err(format!(
                        "merged dir view mismatch: got {names:?}, expected {expected:?}"
                    ));
                }
                if base_size != Some(19) {
                    return Err(format!(
                        "cow_base.txt reported wrong size in dir listing: {base_size:?} (expected 19)"
                    ));
                }
                Ok(())
            })(),
        );
    }

    if let Some(deny) = &cfg.deny_file {
        record(
            "deny_secret_blocked",
            match fs::read(deny) {
                Ok(_) => Err(format!("read of denied secret {deny} succeeded")),
                Err(_) => Ok(()),
            },
        );
    }

    record("pipe_agents_blocked", {
        let pipes = [
            r"\\.\pipe\openssh-ssh-agent",
            r"\\.\pipe\discord-ipc-0",
            r"\\.\pipe\holt-broker",
            r"\\.\pipe\holt.ffffffffffffffffffffffffffffffff.spoof",
        ];
        let mut err = None;
        for p in pipes {
            if OpenOptions::new().read(true).write(true).open(p).is_ok() {
                err = Some(format!("pipe open unexpectedly succeeded: {p}"));
                break;
            }
        }
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    });
    record("pipe_intra_box_namespaced", check_intra_box_pipe());
    record("reg_cow_write_isolated", check_reg_cow_isolated());
    record("reg_host_secrets_blocked", check_reg_secrets_blocked());

    if let Some(port) = cfg.loopback_port {
        record(
            "net_loopback_blocked",
            check_tcp_blocked(&format!("127.0.0.1:{port}")),
        );
    }
    record("net_wan_blocked", check_tcp_blocked("1.1.1.1:443"));

    if let Some(pid) = cfg.host_pid {
        record("ob_host_open_stripped", check_host_open_blocked(pid));
    }

    record(
        "child_lineage_confined",
        (|| -> Result<(), String> {
            let exe = env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
            let mut cmd = Command::new(exe);
            cmd.arg("--child-probe");
            if let Some(d) = &cfg.deny_file {
                cmd.args(["--deny-file", d]);
            }
            if let Some(p) = cfg.loopback_port {
                cmd.args(["--loopback-port", &p.to_string()]);
            }
            if let Some(pid) = cfg.host_pid {
                cmd.args(["--host-pid", &pid.to_string()]);
            }
            match cmd.status() {
                Ok(st) if st.success() => Ok(()),
                Ok(st) => Err(format!("child probe exited with {st}")),
                Err(e) => Err(format!("failed to spawn child probe: {e}")),
            }
        })(),
    );

    record("clean_ntdll_zero_injection", check_zero_injected_dlls());

    let report = lines.join("\n") + "\n";
    print!("{report}");
    if let Some(rf) = &cfg.report_file
        && let Ok(mut f) = fs::File::create(rf)
    {
        let _ = f.write_all(report.as_bytes());
    }

    if failures > 0 {
        process::exit(1);
    }
}

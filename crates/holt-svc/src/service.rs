//! Windows `LocalSystem` service and `\\.\pipe\holt-broker` RPC listener.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

use crate::driver::{DriverPort, to_wide_nul};
use crate::launcher::{ActiveBox, launch_sandboxed};
use crate::rpc::{
    BROKER_PIPE_NAME, BoxStats, BoxSummary, BrokerRequest, BrokerResponse, format_box_id,
    parse_box_id, read_frame, write_frame,
};

const SDDL_REVISION_1: u32 = 1;
const SERVICE_NAME: &str = "HoltSvc";

struct BrokerState {
    driver: DriverPort,
    boxes: Mutex<BTreeMap<[u8; 16], ActiveBox>>,
}

struct PipeStream(HANDLE);

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_bytes: u32 = 0;
        // SAFETY: Valid connected pipe handle and mutable slice buffer.
        let ok = unsafe {
            ReadFile(
                self.0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read_bytes,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ));
        }
        Ok(read_bytes as usize)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written: u32 = 0;
        // SAFETY: Valid connected pipe handle and input slice buffer.
        let ok = unsafe {
            WriteFile(
                self.0,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ));
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        // SAFETY: Valid connected pipe handle.
        unsafe { FlushFileBuffers(self.0) };
        Ok(())
    }
}

/// Runs the broker pipe loop in the foreground (must be invoked under `LocalSystem`).
pub fn run_foreground() -> Result<(), String> {
    let driver = DriverPort::connect()?;
    let abi_ver = driver.ping()?;
    eprintln!("[holt-svc] Connected to \\HoltControlPort (ABI v{abi_ver})");
    let state = Arc::new(BrokerState {
        driver,
        boxes: Mutex::new(BTreeMap::new()),
    });
    serve_pipe_loop(state)
}

/// Runs `holt-svc` under Windows Service Control Manager (`LocalSystem`).
pub fn run_as_service() -> Result<(), String> {
    let mut name = to_wide_nul(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: Standard SCM dispatch entry point with NUL-terminated table.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(format!(
            "StartServiceCtrlDispatcherW failed: Win32 error {} (use --foreground outside SCM)",
            unsafe { GetLastError() }
        ));
    }
    Ok(())
}

static SERVICE_STATUS_HANDLE_CELL: Mutex<usize> = Mutex::new(0);

unsafe extern "system" fn service_ctrl_handler(control: u32) {
    if control == SERVICE_CONTROL_STOP {
        report_service_status(SERVICE_STOP_PENDING);
        std::process::exit(0);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = to_wide_nul(SERVICE_NAME);
    // SAFETY: Registers service control handler with SCM.
    let handle = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), Some(service_ctrl_handler)) };
    if handle.is_null() {
        return;
    }
    if let Ok(mut guard) = SERVICE_STATUS_HANDLE_CELL.lock() {
        *guard = handle as usize;
    }
    report_service_status(SERVICE_START_PENDING);
    let Ok(driver) = DriverPort::connect() else {
        report_service_status(SERVICE_STOPPED);
        return;
    };
    let state = Arc::new(BrokerState {
        driver,
        boxes: Mutex::new(BTreeMap::new()),
    });
    report_service_status(SERVICE_RUNNING);
    let _ = serve_pipe_loop(state);
    report_service_status(SERVICE_STOPPED);
}

fn report_service_status(current_state: u32) {
    let raw = SERVICE_STATUS_HANDLE_CELL.lock().map(|g| *g).unwrap_or(0);
    if raw == 0 {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: if current_state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: `raw` is the handle returned by `RegisterServiceCtrlHandlerW`.
    unsafe { SetServiceStatus(raw as SERVICE_STATUS_HANDLE, &status) };
}

fn serve_pipe_loop(state: Arc<BrokerState>) -> Result<(), String> {
    let pipe_name = to_wide_nul(BROKER_PIPE_NAME);
    // Allow SYSTEM, Administrators, and Authenticated Users to connect to the broker pipe
    // (sandboxed processes are blocked from opening `holt-broker` in Ring 0 NPFS PreCreate).
    let sddl = to_wide_nul("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
    let mut sd: *mut c_void = null_mut();
    // SAFETY: Valid SDDL string; freed on function exit.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            unsafe { GetLastError() }
        ));
    }

    loop {
        let mut sa: SECURITY_ATTRIBUTES = unsafe { zeroed() };
        sa.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = 0;

        // SAFETY: Valid pipe name and security attributes.
        let pipe = unsafe {
            CreateNamedPipeW(
                pipe_name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                &sa,
            )
        };
        if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
            let err = unsafe { GetLastError() };
            unsafe { LocalFree(sd) };
            return Err(format!("CreateNamedPipeW failed: Win32 error {err}"));
        }

        // SAFETY: Waits synchronously for a client connection.
        let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) };
        if connected == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            unsafe { CloseHandle(pipe) };
            continue;
        }

        let state_clone = Arc::clone(&state);
        let raw_pipe = pipe as usize;
        std::thread::spawn(move || {
            handle_client(state_clone, raw_pipe as HANDLE);
        });
    }
}

fn handle_client(state: Arc<BrokerState>, pipe: HANDLE) {
    let mut caller_pid: u32 = 0;
    // SAFETY: Queries client PID of the connected named pipe instance.
    let got_pid = unsafe { GetNamedPipeClientProcessId(pipe, &mut caller_pid) } != 0;

    let mut stream = PipeStream(pipe);
    let response = if !got_pid || caller_pid <= 4 {
        BrokerResponse::Error {
            message: "failed to verify caller PID".to_string(),
        }
    } else {
        match read_frame::<_, BrokerRequest>(&mut stream) {
            Ok(req) => dispatch_request(&state, caller_pid, req),
            Err(e) => BrokerResponse::Error {
                message: format!("invalid RPC request: {e}"),
            },
        }
    };

    let _ = write_frame(&mut stream, &response);
    // SAFETY: Flushes, disconnects, and closes this pipe instance.
    unsafe {
        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
}

fn dispatch_request(state: &BrokerState, caller_pid: u32, req: BrokerRequest) -> BrokerResponse {
    match req {
        BrokerRequest::Ping => match state.driver.ping() {
            Ok(abi_version) => BrokerResponse::Pong { abi_version },
            Err(message) => BrokerResponse::Error { message },
        },
        BrokerRequest::Run {
            profile_toml,
            exe_path,
            args,
            cwd,
            wait,
        } => match launch_sandboxed(
            &state.driver,
            caller_pid,
            &profile_toml,
            &exe_path,
            &args,
            cwd.as_deref(),
            wait,
        ) {
            Ok(outcome) => {
                let box_id_hex = format_box_id(&outcome.box_id);
                if let Some(active) = outcome.active_box
                    && let Ok(mut map) = state.boxes.lock()
                {
                    map.insert(active.box_id, active);
                }
                BrokerResponse::Launched {
                    box_id_hex,
                    root_pid: outcome.root_pid,
                    exit_code: outcome.exit_code,
                    stats: outcome.stats,
                }
            }
            Err(message) => BrokerResponse::Error { message },
        },
        BrokerRequest::Install {
            name,
            source_path,
            args,
            use_shim,
        } => match crate::installer::win::install_application(
            &state.driver,
            caller_pid,
            &name,
            &source_path,
            &args,
            use_shim,
        ) {
            Ok(out) => BrokerResponse::Installed {
                name: out.name,
                method: out.method,
                install_dir: out.install_dir,
                profile_path: out.profile_path,
                box_id_hex: out.box_id_hex,
                exit_code: out.exit_code,
                files_installed: out.files_installed,
            },
            Err(message) => BrokerResponse::Error { message },
        },
        BrokerRequest::Stats { box_id_hex } => match parse_box_id(&box_id_hex) {
            Ok(id) => match state.driver.query_stats(id) {
                Ok(s) => BrokerResponse::Stats {
                    stats: BoxStats {
                        active_processes: s.active_processes,
                        denied_opens: s.denied_opens,
                        cow_promotions: s.cow_promotions,
                        tombstone_count: s.tombstone_count,
                        blocked_hid_opens: s.blocked_hid_opens,
                        blocked_net_flows: s.blocked_net_flows,
                    },
                },
                Err(message) => BrokerResponse::Error { message },
            },
            Err(message) => BrokerResponse::Error { message },
        },
        BrokerRequest::List => {
            let boxes = state
                .boxes
                .lock()
                .map(|m| {
                    m.values()
                        .map(|b| BoxSummary {
                            box_id_hex: format_box_id(&b.box_id),
                            name: b.name.clone(),
                            root_pid: b.root_pid,
                        })
                        .collect()
                })
                .unwrap_or_default();
            BrokerResponse::Boxes { boxes }
        }
        BrokerRequest::StoredBoxes => {
            let active_ids: BTreeSet<String> = state
                .boxes
                .lock()
                .map(|m| m.keys().map(format_box_id).collect())
                .unwrap_or_default();
            match crate::box_store::list_stored_boxes_in(
                Path::new(crate::box_store::HOLT_BOXES_ROOT),
                &active_ids,
            ) {
                Ok(boxes) => BrokerResponse::StoredBoxes { boxes },
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::Diff { box_id_hex } => {
            let is_active = parse_box_id(&box_id_hex)
                .ok()
                .and_then(|id| state.boxes.lock().ok().map(|m| m.contains_key(&id)))
                .unwrap_or(false);
            match crate::box_store::diff_box(&box_id_hex, is_active) {
                Ok((canonical, fs_entries, reg_entries)) => BrokerResponse::Diff {
                    box_id_hex: canonical,
                    fs_entries,
                    reg_entries,
                },
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::Wipe { box_id_hex } => {
            let is_active = parse_box_id(&box_id_hex)
                .ok()
                .and_then(|id| state.boxes.lock().ok().map(|m| m.contains_key(&id)))
                .unwrap_or(false);
            match crate::box_store::wipe_box_in(
                Path::new(crate::box_store::HOLT_BOXES_ROOT),
                &box_id_hex,
                is_active,
            ) {
                Ok(()) => BrokerResponse::Ok,
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::Kill { box_id_hex } => match parse_box_id(&box_id_hex) {
            Ok(id) => {
                let removed = state.boxes.lock().ok().and_then(|mut m| m.remove(&id));
                drop(removed);
                let _ = state.driver.unregister_box(id);
                BrokerResponse::Ok
            }
            Err(message) => BrokerResponse::Error { message },
        },
        BrokerRequest::PortalImportFile {
            box_id_hex,
            host_src_path,
            dest_name,
        } => match crate::portal::import_file(&box_id_hex, &host_src_path, dest_name.as_deref()) {
            Ok((path, bytes)) => BrokerResponse::PortalTransferred { path, bytes },
            Err(message) => BrokerResponse::Error { message },
        },
        BrokerRequest::PortalExportFile {
            box_id_hex,
            src_name,
            host_dst_path,
        } => match crate::portal::export_file(&box_id_hex, &src_name, &host_dst_path) {
            Ok(bytes) => BrokerResponse::PortalTransferred {
                path: host_dst_path,
                bytes,
            },
            Err(message) => BrokerResponse::Error { message },
        },
        BrokerRequest::PortalPasteText { box_id_hex, text } => {
            match crate::portal::paste_clipboard(&box_id_hex, &text) {
                Ok((path, bytes)) => BrokerResponse::PortalTransferred {
                    path,
                    bytes: bytes as u64,
                },
                Err(message) => BrokerResponse::Error { message },
            }
        }
    }
}

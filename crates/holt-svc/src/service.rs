//! Windows `LocalSystem` service and `\\.\pipe\holt-broker` RPC listener.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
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

use crate::box_registry::{BoxRegistry, kill_box, wait_registered};
use crate::box_store::{CallerIdentity, HOLT_BOXES_ROOT, read_box_owner_in};
use crate::driver::{DriverPort, to_wide_nul};
use crate::launcher::launch_sandboxed;
use crate::rpc::{
    BROKER_PIPE_NAME, BoxStats, BoxSummary, BrokerRequest, BrokerResponse, DIFF_PAGE_BUDGET_BYTES,
    DiffPageError, diff_page, encode_frame, format_box_id, parse_box_id, read_frame,
};
use crate::security::{PipeImpersonationGuard, create_dir_with_sddl, sddl_to_sd};
use crate::token::resolve_caller_identity_from_pipe;

const SERVICE_NAME: &str = "HoltSvc";
const MAX_CONCURRENT_CLIENTS: usize = 64;
const WORKER_SLOT_WAIT: Duration = Duration::from_secs(2);

struct WorkerLimiter {
    active: Mutex<usize>,
    cv: Condvar,
}

impl WorkerLimiter {
    fn new() -> Self {
        Self {
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn acquire(self: &Arc<Self>) -> Option<WorkerPermit> {
        let mut count = self.active.lock().ok()?;
        let deadline = std::time::Instant::now() + WORKER_SLOT_WAIT;
        while *count >= MAX_CONCURRENT_CLIENTS {
            let rem = deadline.checked_duration_since(std::time::Instant::now())?;
            let (next, res) = self.cv.wait_timeout(count, rem).ok()?;
            count = next;
            if res.timed_out() && *count >= MAX_CONCURRENT_CLIENTS {
                return None;
            }
        }
        *count += 1;
        Some(WorkerPermit(Arc::clone(self)))
    }
}

struct WorkerPermit(Arc<WorkerLimiter>);

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        if let Ok(mut count) = self.0.active.lock() {
            *count = count.saturating_sub(1);
            self.0.cv.notify_one();
        }
    }
}

struct BrokerState {
    driver: Arc<DriverPort>,
    boxes: Arc<BoxRegistry>,
    _hid_watcher: Option<crate::hid::HidHotplugWatcher>,
}

/// Builds the broker state and starts the reaper and HID hot-plug watcher threads.
fn start_broker(driver: DriverPort) -> Result<Arc<BrokerState>, String> {
    let driver = Arc::new(driver);
    let boxes = Arc::new(BoxRegistry::new()?);
    let hid_watcher =
        match crate::hid::HidHotplugWatcher::start(Arc::clone(&driver), Arc::clone(&boxes)) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("[holt-svc] HID hot-plug watcher disabled: {e}");
                None
            }
        };
    let state = Arc::new(BrokerState {
        driver,
        boxes,
        _hid_watcher: hid_watcher,
    });
    let reaper_state = Arc::clone(&state);
    std::thread::spawn(move || reaper_state.boxes.run_reaper(&reaper_state.driver));
    Ok(state)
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
    serve_pipe_loop(start_broker(driver)?)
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
    let Ok(state) = DriverPort::connect().and_then(start_broker) else {
        report_service_status(SERVICE_STOPPED);
        return;
    };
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
    let sd = sddl_to_sd("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)", BROKER_PIPE_NAME)?;
    let limiter = Arc::new(WorkerLimiter::new());

    loop {
        let mut sa: SECURITY_ATTRIBUTES = unsafe { zeroed() };
        sa.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
        sa.lpSecurityDescriptor = sd.0;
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
            return Err(format!("CreateNamedPipeW failed: Win32 error {err}"));
        }

        // SAFETY: Waits synchronously for a client connection.
        let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) };
        if connected == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            unsafe { CloseHandle(pipe) };
            continue;
        }

        let Some(permit) = limiter.acquire() else {
            eprintln!("[holt-svc] rejecting pipe client: worker pool saturated");
            unsafe {
                DisconnectNamedPipe(pipe);
                CloseHandle(pipe);
            }
            continue;
        };

        let state_clone = Arc::clone(&state);
        let raw_pipe = pipe as usize;
        std::thread::spawn(move || {
            let _permit = permit;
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
            Err(e) => BrokerResponse::Error {
                message: format!("invalid RPC request: {e}"),
            },
            // Windows NPFS requires at least one read before `ImpersonateNamedPipeClient`.
            Ok(req) => match resolve_caller_identity_from_pipe(pipe, caller_pid) {
                Err(e) => BrokerResponse::Error {
                    message: format!("failed to verify caller identity: {e}"),
                },
                Ok(caller) => dispatch_request(&state, pipe, &caller, req),
            },
        }
    };

    // Encode before writing so a reply that cannot fit in a frame becomes an
    // error the client can read instead of a dropped connection.
    let frame = encode_frame(&response).or_else(|message| {
        encode_frame(&BrokerResponse::Error {
            message: format!("broker reply could not be sent: {message}"),
        })
    });
    match frame {
        Ok(bytes) => {
            if let Err(e) = stream.write_all(&bytes) {
                eprintln!("[holt-svc] failed sending reply to pid {caller_pid}: {e}");
            }
        }
        Err(e) => eprintln!("[holt-svc] failed encoding reply to pid {caller_pid}: {e}"),
    }
    // SAFETY: Flushes, disconnects, and closes this pipe instance.
    unsafe {
        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
}

fn authorize_box_request(
    state: &BrokerState,
    caller: &CallerIdentity,
    box_id_hex: &str,
) -> Result<([u8; 16], String, bool), String> {
    let id = parse_box_id(box_id_hex)?;
    let canonical = format_box_id(&id);
    let active_owner = state.boxes.lock().get(&id).map(|b| b.owner_sid.clone());
    let is_active = active_owner.is_some();
    let owner = active_owner.or_else(|| read_box_owner_in(Path::new(HOLT_BOXES_ROOT), &canonical));
    caller.authorize_box(&canonical, owner.as_deref())?;
    Ok((id, canonical, is_active))
}

fn dispatch_request(
    state: &BrokerState,
    pipe: HANDLE,
    caller: &CallerIdentity,
    req: BrokerRequest,
) -> BrokerResponse {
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
        } => {
            let active = match launch_sandboxed(
                &state.driver,
                &state.boxes,
                pipe,
                caller.pid,
                &profile_toml,
                &exe_path,
                &args,
                cwd.as_deref(),
            ) {
                Ok(a) => a,
                Err(message) => return BrokerResponse::Error { message },
            };
            let box_id_hex = format_box_id(&active.box_id);
            let root_pid = active.root_pid;
            if !wait {
                state.boxes.insert_detached(&state.driver, active);
                return BrokerResponse::Launched {
                    box_id_hex,
                    root_pid,
                    exit_code: None,
                    stats: None,
                };
            }
            match wait_registered(&state.driver, &state.boxes, active) {
                Ok(exited) => BrokerResponse::Launched {
                    box_id_hex,
                    root_pid,
                    exit_code: Some(exited.exit_code),
                    stats: exited.stats,
                },
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::Install {
            name,
            source_path,
            args,
            use_shim,
        } => {
            if !caller.is_admin {
                return BrokerResponse::Error {
                    message: "access denied: machine-wide `holt install` requires an elevated administrator"
                        .to_string(),
                };
            }
            match crate::installer::win::install_application(
                &state.driver,
                &state.boxes,
                pipe,
                caller.pid,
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
            }
        }
        BrokerRequest::Stats { box_id_hex } => {
            match authorize_box_request(state, caller, &box_id_hex) {
                Ok((id, _, _)) => match state.driver.query_stats(id) {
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
            }
        }
        BrokerRequest::List => {
            let boxes = state
                .boxes
                .lock()
                .values()
                .filter(|b| caller.is_admin || b.owner_sid.eq_ignore_ascii_case(&caller.sid))
                .map(|b| BoxSummary {
                    box_id_hex: format_box_id(&b.box_id),
                    name: b.name.clone(),
                    root_pid: b.root_pid,
                })
                .collect();
            BrokerResponse::Boxes { boxes }
        }
        BrokerRequest::StoredBoxes => {
            let active_ids: BTreeSet<String> =
                state.boxes.lock().keys().map(format_box_id).collect();
            match crate::box_store::list_stored_boxes_in(
                Path::new(HOLT_BOXES_ROOT),
                &active_ids,
                caller,
            ) {
                Ok(boxes) => BrokerResponse::StoredBoxes { boxes },
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::Diff {
            box_id_hex,
            offset,
            snapshot,
        } => {
            let (id, canonical, _) = match authorize_box_request(state, caller, &box_id_hex) {
                Ok(v) => v,
                Err(message) => return BrokerResponse::Error { message },
            };
            let active_hive = match state.boxes.duplicate_hive_root(&id) {
                Ok(h) => h,
                Err(message) => return BrokerResponse::Error { message },
            };
            let (canonical, fs, reg) = match crate::box_store::diff_box(&canonical, active_hive) {
                Ok(v) => v,
                Err(message) => return BrokerResponse::Error { message },
            };
            match diff_page(fs, reg, offset, snapshot, DIFF_PAGE_BUDGET_BYTES) {
                Ok(page) => BrokerResponse::Diff {
                    box_id_hex: canonical,
                    fs_entries: page.fs_entries,
                    reg_entries: page.reg_entries,
                    total_entries: page.total_entries,
                    next_offset: page.next_offset,
                    snapshot: page.snapshot,
                },
                Err(DiffPageError::Changed) => BrokerResponse::DiffChanged {
                    box_id_hex: canonical,
                },
                Err(DiffPageError::Invalid(message)) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::Wipe { box_id_hex } => {
            match authorize_box_request(state, caller, &box_id_hex) {
                Ok((_, canonical, is_active)) => {
                    match crate::box_store::wipe_box_in(
                        Path::new(HOLT_BOXES_ROOT),
                        &canonical,
                        is_active,
                    ) {
                        Ok(()) => BrokerResponse::Ok,
                        Err(message) => BrokerResponse::Error { message },
                    }
                }
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::Kill { box_id_hex } => {
            match authorize_box_request(state, caller, &box_id_hex) {
                Ok((id, _, _)) => match kill_box(&state.driver, &state.boxes, id) {
                    Ok(()) => BrokerResponse::Ok,
                    Err(message) => BrokerResponse::Error { message },
                },
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::PortalImportFile {
            box_id_hex,
            host_src_path,
            dest_name,
        } => handle_portal_import(state, pipe, caller, &box_id_hex, &host_src_path, dest_name),
        BrokerRequest::PortalExportFile {
            box_id_hex,
            src_name,
            host_dst_path,
        } => handle_portal_export(state, pipe, caller, &box_id_hex, &src_name, host_dst_path),
        BrokerRequest::PortalPasteText { box_id_hex, text } => {
            match authorize_box_request(state, caller, &box_id_hex) {
                Ok((_, canonical, _)) => match crate::portal::paste_clipboard(&canonical, &text) {
                    Ok((path, bytes)) => BrokerResponse::PortalTransferred {
                        path,
                        bytes: bytes as u64,
                    },
                    Err(message) => BrokerResponse::Error { message },
                },
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::ListProfiles => {
            match crate::installer::list_profiles_in(Path::new(
                crate::installer::HOLT_PROFILES_ROOT,
            )) {
                Ok(profiles) => BrokerResponse::Profiles { profiles },
                Err(message) => BrokerResponse::Error { message },
            }
        }
        BrokerRequest::SaveProfile { name, toml } => {
            if !caller.is_admin {
                return BrokerResponse::Error {
                    message:
                        "access denied: saving machine-wide profiles requires an elevated administrator"
                            .to_string(),
                };
            }
            let safe_name = match crate::installer::validate_app_name(&name) {
                Ok(n) => n,
                Err(message) => return BrokerResponse::Error { message },
            };
            if let Err(e) = holt_policy::Profile::from_toml(&toml) {
                return BrokerResponse::Error {
                    message: e.to_string(),
                };
            }
            let ro_root_sddl = "D:(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;WD)";
            if let Err(message) =
                create_dir_with_sddl(crate::installer::HOLT_PROFILES_ROOT, ro_root_sddl)
            {
                return BrokerResponse::Error { message };
            }
            let path = format!(r"{}\{safe_name}.toml", crate::installer::HOLT_PROFILES_ROOT);
            match std::fs::write(&path, &toml) {
                Ok(()) => BrokerResponse::Ok,
                Err(e) => BrokerResponse::Error {
                    message: format!("failed writing {path}: {e}"),
                },
            }
        }
    }
}

fn handle_portal_import(
    state: &BrokerState,
    pipe: HANDLE,
    caller: &CallerIdentity,
    box_id_hex: &str,
    host_src_path: &str,
    dest_name: Option<String>,
) -> BrokerResponse {
    let (_, canonical, _) = match authorize_box_request(state, caller, box_id_hex) {
        Ok(v) => v,
        Err(message) => return BrokerResponse::Error { message },
    };
    let raw_name = match dest_name {
        Some(n) => n,
        None => match Path::new(host_src_path)
            .file_name()
            .and_then(|s| s.to_str())
        {
            Some(n) => n.to_string(),
            None => {
                return BrokerResponse::Error {
                    message: "host source path has no valid UTF-8 filename".to_string(),
                };
            }
        },
    };
    // Open host source file while impersonating the caller so `LocalSystem`
    // cannot be abused to read files the caller lacks permission to access.
    let opened = {
        let _imp = match PipeImpersonationGuard::begin(pipe) {
            Ok(g) => g,
            Err(message) => return BrokerResponse::Error { message },
        };
        std::fs::File::open(host_src_path)
            .map_err(|e| format!("failed opening host file '{host_src_path}': {e}"))
    };
    let src_file = match opened {
        Ok(f) => f,
        Err(message) => return BrokerResponse::Error { message },
    };
    match crate::portal::import_from_opened_file(&canonical, src_file, &raw_name) {
        Ok((path, bytes)) => BrokerResponse::PortalTransferred { path, bytes },
        Err(message) => BrokerResponse::Error { message },
    }
}

fn handle_portal_export(
    state: &BrokerState,
    pipe: HANDLE,
    caller: &CallerIdentity,
    box_id_hex: &str,
    src_name: &str,
    host_dst_path: String,
) -> BrokerResponse {
    let (_, canonical, _) = match authorize_box_request(state, caller, box_id_hex) {
        Ok(v) => v,
        Err(message) => return BrokerResponse::Error { message },
    };
    let src =
        match crate::portal::open_export_source(Path::new(HOLT_BOXES_ROOT), &canonical, src_name) {
            Ok(f) => f,
            Err(message) => return BrokerResponse::Error { message },
        };
    // Write the host destination while impersonating the caller so `LocalSystem`
    // cannot be abused to overwrite files outside the caller's permissions.
    let written = {
        let _imp = match PipeImpersonationGuard::begin(pipe) {
            Ok(g) => g,
            Err(message) => return BrokerResponse::Error { message },
        };
        crate::portal::write_export(src, Path::new(&host_dst_path))
    };
    match written {
        Ok(bytes) => BrokerResponse::PortalTransferred {
            path: host_dst_path,
            bytes,
        },
        Err(message) => BrokerResponse::Error { message },
    }
}

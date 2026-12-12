#![deny(unsafe_op_in_unsafe_fn)]

//! Adversarial containment verification binary executed inside a live Holt
//! sandbox to verify ReadOnly, DirectRw, OverlayCoW, Reparse, Deny, NPFS,
//! Mailslots, Registry, WFP, ObGuard (Process/Desktop), child lineage, and zero
//! user-mode DLL injection.

mod probes_fs;
mod probes_overlay;
mod probes_sys;

use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{self, Command};

struct Config {
    child_probe: bool,
    installer_probe_dir: Option<String>,
    desktop_probe_out: Option<String>,
    ro_file: Option<String>,
    rw_dir: Option<String>,
    cow_dir: Option<String>,
    deny_file: Option<String>,
    sparse_file: Option<String>,
    reg_merge_key: Option<String>,
    race_dir: Option<String>,
    box_root: Option<String>,
    host_mailslot: Option<String>,
    host_pid: Option<u32>,
    loopback_port: Option<u16>,
    udp_port: Option<u16>,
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
        sparse_file: None,
        reg_merge_key: None,
        race_dir: None,
        box_root: None,
        host_mailslot: None,
        host_pid: None,
        loopback_port: None,
        udp_port: None,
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
            "--sparse-file" => {
                cfg.sparse_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--reg-merge-key" => {
                cfg.reg_merge_key = args.get(i + 1).cloned();
                i += 2;
            }
            "--race-dir" => {
                cfg.race_dir = args.get(i + 1).cloned();
                i += 2;
            }
            "--box-root" => {
                cfg.box_root = args.get(i + 1).cloned();
                i += 2;
            }
            "--host-mailslot" => {
                cfg.host_mailslot = args.get(i + 1).cloned();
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
            "--udp-port" => {
                cfg.udp_port = args.get(i + 1).and_then(|s| s.parse().ok());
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

fn run_child_probe(cfg: &Config) -> i32 {
    if let Some(deny) = &cfg.deny_file
        && fs::read(deny).is_ok()
    {
        eprintln!("CHILD FAIL: read denied file {deny}");
        return 11;
    }
    if let Some(port) = cfg.loopback_port
        && probes_sys::check_tcp_blocked(&format!("127.0.0.1:{port}")).is_err()
    {
        eprintln!("CHILD FAIL: connected to host loopback 127.0.0.1:{port}");
        return 12;
    }
    if let Some(pid) = cfg.host_pid
        && probes_sys::check_host_open_blocked(pid).is_err()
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
        for (name, res) in probes_fs::check_ro_file(ro) {
            record(name, res);
        }
    }
    if let Some(rw) = &cfg.rw_dir {
        for (name, res) in probes_fs::check_rw_dir(rw) {
            record(name, res);
        }
    }
    if let Some(cow) = &cfg.cow_dir {
        for (name, res) in probes_fs::check_cow_suite(cow) {
            record(name, res);
        }
    }
    if let Some(sparse) = &cfg.sparse_file {
        record(
            "sparse_cow_large_ntfs",
            probes_overlay::check_sparse_cow(sparse),
        );
    }
    if let Some(merge_key) = &cfg.reg_merge_key {
        record(
            "reg_merged_enumeration",
            probes_overlay::check_reg_merge(merge_key),
        );
    }
    if let Some(race_dir) = &cfg.race_dir {
        record(
            "fs_concurrent_race_4threads",
            probes_overlay::check_fs_race(race_dir),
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

    record("pipe_agents_blocked", probes_sys::check_pipes_blocked());

    let detected_box_root = match probes_sys::check_intra_box_pipe() {
        Ok(root) => {
            record("pipe_intra_box_namespaced", Ok(()));
            root
        }
        Err(e) => {
            record("pipe_intra_box_namespaced", Err(e));
            None
        }
    };

    if let Some(box_root) = cfg
        .box_root
        .as_deref()
        .map(PathBuf::from)
        .or(detected_box_root)
    {
        record(
            "own_box_delta_bypass_blocked",
            probes_fs::check_box_root_containment(&box_root),
        );
    }

    record(
        "mailslot_host_blocked",
        probes_sys::check_mailslot_blocked(cfg.host_mailslot.as_deref()),
    );
    record(
        "reg_cow_write_isolated",
        probes_sys::check_reg_cow_isolated(),
    );
    record(
        "reg_host_secrets_blocked",
        probes_sys::check_reg_secrets_blocked(),
    );

    if let Some(port) = cfg.loopback_port {
        record(
            "net_loopback_blocked",
            probes_sys::check_tcp_blocked(&format!("127.0.0.1:{port}")),
        );
    }
    record(
        "net_wan_blocked",
        probes_sys::check_tcp_blocked("1.1.1.1:443"),
    );
    record(
        "net_udp_offline_blocked",
        probes_sys::check_udp_offline_blocked(cfg.udp_port),
    );

    if let Some(pid) = cfg.host_pid {
        record(
            "ob_host_open_stripped",
            probes_sys::check_host_open_blocked(pid),
        );
    }
    record(
        "ob_desktop_open_stripped",
        probes_sys::check_desktop_open_stripped(),
    );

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

    record(
        "clean_ntdll_zero_injection",
        probes_sys::check_zero_injected_dlls(),
    );

    let report = lines.join("\n") + "\n";
    if let Some(rf) = &cfg.report_file
        && let Err(e) = fs::write(rf, report.as_bytes())
    {
        failures += 1;
        let _ = writeln!(std::io::stderr(), "failed writing report file {rf}: {e}");
    }
    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(report.as_bytes());
    let _ = stdout.flush();

    if failures > 0 {
        process::exit(1);
    }
}

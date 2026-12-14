#![deny(unsafe_op_in_unsafe_fn)]
#![forbid(unsafe_code)]

//! Unprivileged CLI talking to `holt-svc` over `\\.\pipe\holt-broker`.

use std::env;
use std::fs;
use std::process;

use holt_svc::rpc::{BrokerRequest, BrokerResponse};

#[cfg(windows)]
fn send_rpc(req: &BrokerRequest) -> Result<BrokerResponse, String> {
    use holt_svc::rpc::{BROKER_PIPE_NAME, read_frame, write_frame};
    use std::thread;
    use std::time::Duration;

    const ERROR_PIPE_BUSY: i32 = 231;
    let mut pipe = None;
    let mut last_err = None;
    for attempt in 0..40 {
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(BROKER_PIPE_NAME)
        {
            Ok(p) => {
                pipe = Some(p);
                break;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 39 => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let mut pipe = pipe.ok_or_else(|| {
        let err = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "pipe unavailable".to_string());
        format!("failed to connect to {BROKER_PIPE_NAME}: {err}")
    })?;
    write_frame(&mut pipe, req).map_err(|e| format!("failed to write RPC request: {e}"))?;
    read_frame(&mut pipe).map_err(|e| format!("failed to read RPC response: {e}"))
}

#[cfg(not(windows))]
fn send_rpc(_req: &BrokerRequest) -> Result<BrokerResponse, String> {
    Err("holt CLI requires Windows with holt-svc running".to_string())
}

fn usage() -> ! {
    eprintln!(
        "Usage:\n  holt ping\n  holt ps\n  holt boxes\n  holt stats <box-id>\n  holt diff <box-id>\n  holt wipe <box-id>\n  holt kill <box-id>\n  holt portal import <box-id> <host-file> [dest-name]\n  holt portal export <box-id> <portal-name> <host-dest>\n  holt portal paste <box-id> <text>\n  holt save-profile --name <app> <profile.toml>\n  holt install --name <app> [--shim] <archive.zip|setup.exe|pkg.msi> [-- args...]\n  holt run --profile <file.toml> [--no-wait] [--cwd <dir>] [-- <exe> [args...]]"
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
    };

    let req = match cmd {
        "--version" | "-V" => {
            println!("holt {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        "ping" => BrokerRequest::Ping,
        "ps" => BrokerRequest::List,
        "boxes" => BrokerRequest::StoredBoxes,
        "stats" => {
            let Some(id) = args.get(1) else { usage() };
            BrokerRequest::Stats {
                box_id_hex: id.clone(),
            }
        }
        "diff" => {
            let Some(id) = args.get(1) else { usage() };
            BrokerRequest::Diff {
                box_id_hex: id.clone(),
                offset: 0,
                snapshot: None,
            }
        }
        "wipe" => {
            let Some(id) = args.get(1) else { usage() };
            BrokerRequest::Wipe {
                box_id_hex: id.clone(),
            }
        }
        "kill" => {
            let Some(id) = args.get(1) else { usage() };
            BrokerRequest::Kill {
                box_id_hex: id.clone(),
            }
        }
        "portal" => parse_portal_args(&args[1..]),
        "save-profile" => parse_save_profile_args(&args[1..]),
        "install" => parse_install_args(&args[1..]),
        "run" => parse_run_args(&args[1..]),
        _ => usage(),
    };

    let reply = match &req {
        BrokerRequest::Diff { box_id_hex, .. } => fetch_full_diff(box_id_hex),
        _ => send_rpc(&req),
    };
    match reply {
        Ok(BrokerResponse::Pong { abi_version }) => {
            println!("holt.sys online (ABI v{abi_version})");
        }
        Ok(BrokerResponse::Launched {
            box_id_hex,
            root_pid,
            exit_code,
            stats,
        }) => {
            println!("box={box_id_hex} root_pid={root_pid}");
            if let Some(s) = stats {
                println!(
                    "stats: denied_opens={} blocked_net_flows={} blocked_hid_opens={} cow_promotions={} tombstones={} active_processes={}",
                    s.denied_opens,
                    s.blocked_net_flows,
                    s.blocked_hid_opens,
                    s.cow_promotions,
                    s.tombstone_count,
                    s.active_processes
                );
            }
            if let Some(code) = exit_code {
                println!("exit_code={code}");
                process::exit(code as i32);
            }
        }
        Ok(BrokerResponse::Installed {
            name,
            method,
            install_dir,
            profile_path,
            box_id_hex,
            exit_code,
            files_installed,
        }) => {
            println!(
                "installed={name} method={method} files={files_installed} dir={install_dir} profile={profile_path} exit_code={exit_code}"
            );
            if let Some(id) = box_id_hex {
                println!("box={id}");
            }
            if exit_code != 0 {
                process::exit(exit_code as i32);
            }
        }
        Ok(BrokerResponse::Stats { stats }) => {
            println!("{stats:?}");
        }
        Ok(BrokerResponse::Boxes { boxes }) => {
            if boxes.is_empty() {
                println!("no active boxes");
            } else {
                for b in boxes {
                    println!("{}  pid={}  name={}", b.box_id_hex, b.root_pid, b.name);
                }
            }
        }
        Ok(BrokerResponse::StoredBoxes { boxes }) => {
            if boxes.is_empty() {
                println!("no stored boxes");
            } else {
                for b in boxes {
                    let state = if b.active { "active" } else { "stopped" };
                    let name = b.name.as_deref().unwrap_or("-");
                    match &b.fs_scan_error {
                        None => println!(
                            "{}  state={}  name={}  fs_files={}  fs_bytes={}  reg_hive={}",
                            b.box_id_hex,
                            state,
                            name,
                            b.fs_file_count,
                            b.fs_total_bytes,
                            b.has_reg_hive
                        ),
                        Some(e) => println!(
                            "{}  state={}  name={}  fs_scan_error={}  reg_hive={}",
                            b.box_id_hex, state, name, e, b.has_reg_hive
                        ),
                    }
                }
            }
        }
        Ok(BrokerResponse::Diff {
            box_id_hex,
            fs_entries,
            reg_entries,
            ..
        }) => {
            println!(
                "diff box={} fs_files={} reg_keys={}",
                box_id_hex,
                fs_entries.len(),
                reg_entries.len()
            );
            for f in fs_entries {
                println!("FS   {:>10}  {}", f.size_bytes, f.logical_path);
            }
            for r in reg_entries {
                if r.values.is_empty() {
                    println!("REG  {}", r.key_path);
                } else {
                    println!("REG  {}  [{}]", r.key_path, r.values.join(", "));
                }
            }
        }
        Ok(BrokerResponse::Profiles { profiles }) => {
            if profiles.is_empty() {
                println!("no profiles");
            } else {
                for p in profiles {
                    println!("{}  {}", p.name, p.path);
                }
            }
        }
        Ok(BrokerResponse::PortalTransferred { path, bytes }) => {
            println!("transferred={bytes} path={path}");
        }
        Ok(BrokerResponse::DiffChanged { box_id_hex }) => {
            eprintln!("error: box {box_id_hex} changed while its diff was being read; try again");
            process::exit(1);
        }
        Ok(BrokerResponse::Ok) => println!("ok"),
        Ok(BrokerResponse::Error { message }) => {
            eprintln!("error: {message}");
            process::exit(1);
        }
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(1);
        }
    }
}

/// Times a diff read restarts because the box changed between pages.
const DIFF_READ_ATTEMPTS: u32 = 5;

/// Requests every page of a box diff and merges them into one reply. Pages
/// are only merged when they come from the same snapshot; if the box changes
/// mid-read, the read starts over.
fn fetch_full_diff(box_id_hex: &str) -> Result<BrokerResponse, String> {
    for _ in 0..DIFF_READ_ATTEMPTS {
        if let Some(reply) = fetch_diff_snapshot(box_id_hex)? {
            return Ok(reply);
        }
    }
    Err(format!(
        "box diff kept changing while it was read ({DIFF_READ_ATTEMPTS} attempts); try again once the box is idle"
    ))
}

/// Returns `None` when the broker reports the diff changed mid-read.
fn fetch_diff_snapshot(box_id_hex: &str) -> Result<Option<BrokerResponse>, String> {
    let mut fs_all = Vec::new();
    let mut reg_all = Vec::new();
    let mut offset = 0u64;
    let mut expected = None;
    loop {
        let reply = send_rpc(&BrokerRequest::Diff {
            box_id_hex: box_id_hex.to_string(),
            offset,
            snapshot: expected,
        })?;
        let (canonical, fs_entries, reg_entries, total_entries, next_offset, snapshot) = match reply
        {
            BrokerResponse::Diff {
                box_id_hex,
                fs_entries,
                reg_entries,
                total_entries,
                next_offset,
                snapshot,
            } => (
                box_id_hex,
                fs_entries,
                reg_entries,
                total_entries,
                next_offset,
                snapshot,
            ),
            BrokerResponse::DiffChanged { .. } => return Ok(None),
            other => return Ok(Some(other)),
        };
        expected = Some(snapshot);
        fs_all.extend(fs_entries);
        reg_all.extend(reg_entries);
        match next_offset {
            Some(next) if next > offset => offset = next,
            Some(next) => return Err(format!("broker diff paging stalled at offset {next}")),
            None => {
                return Ok(Some(BrokerResponse::Diff {
                    box_id_hex: canonical,
                    fs_entries: fs_all,
                    reg_entries: reg_all,
                    total_entries,
                    next_offset: None,
                    snapshot,
                }));
            }
        }
    }
}

fn parse_portal_args(args: &[String]) -> BrokerRequest {
    let Some(sub) = args.first().map(String::as_str) else {
        usage();
    };
    match sub {
        "import" => {
            let (Some(id), Some(src)) = (args.get(1), args.get(2)) else {
                usage();
            };
            BrokerRequest::PortalImportFile {
                box_id_hex: id.clone(),
                host_src_path: src.clone(),
                dest_name: args.get(3).cloned(),
            }
        }
        "export" => {
            let (Some(id), Some(name), Some(dst)) = (args.get(1), args.get(2), args.get(3)) else {
                usage();
            };
            BrokerRequest::PortalExportFile {
                box_id_hex: id.clone(),
                src_name: name.clone(),
                host_dst_path: dst.clone(),
            }
        }
        "paste" => {
            let (Some(id), Some(text)) = (args.get(1), args.get(2)) else {
                usage();
            };
            BrokerRequest::PortalPasteText {
                box_id_hex: id.clone(),
                text: text.clone(),
            }
        }
        _ => usage(),
    }
}

fn parse_save_profile_args(args: &[String]) -> BrokerRequest {
    let mut name: Option<String> = None;
    let mut toml_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                name = args.get(i + 1).cloned();
                i += 2;
            }
            other if toml_path.is_none() => {
                toml_path = Some(other.to_string());
                i += 1;
            }
            _ => usage(),
        }
    }
    let (Some(name), Some(toml_path)) = (name, toml_path) else {
        eprintln!("error: --name <app> and <profile.toml> are required");
        usage();
    };
    let toml = match fs::read_to_string(&toml_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read profile '{toml_path}': {e}");
            process::exit(1);
        }
    };
    BrokerRequest::SaveProfile { name, toml }
}

fn parse_install_args(args: &[String]) -> BrokerRequest {
    let mut name: Option<String> = None;
    let mut use_shim = false;
    let mut source_path: Option<String> = None;
    let mut installer_args: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                name = args.get(i + 1).cloned();
                i += 2;
            }
            "--shim" => {
                use_shim = true;
                i += 1;
            }
            "--" => {
                installer_args = args[i + 1..].to_vec();
                break;
            }
            other if source_path.is_none() => {
                source_path = Some(other.to_string());
                i += 1;
            }
            other => {
                installer_args.push(other.to_string());
                i += 1;
            }
        }
    }

    let Some(name) = name else {
        eprintln!("error: --name <app> is required");
        usage();
    };
    let Some(source_path) = source_path else {
        eprintln!("error: installer or archive path is required");
        usage();
    };

    BrokerRequest::Install {
        name,
        source_path,
        args: installer_args,
        use_shim,
    }
}

fn parse_run_args(args: &[String]) -> BrokerRequest {
    let mut profile_path: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut wait = true;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--profile" => {
                profile_path = args.get(i + 1).cloned();
                i += 2;
            }
            "--cwd" => {
                cwd = args.get(i + 1).cloned();
                i += 2;
            }
            "--no-wait" => {
                wait = false;
                i += 1;
            }
            "--" => {
                i += 1;
                break;
            }
            _ => break,
        }
    }

    let Some(profile_path) = profile_path else {
        eprintln!("error: --profile <file.toml> is required");
        usage();
    };
    let profile_toml = match fs::read_to_string(&profile_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read profile '{profile_path}': {e}");
            process::exit(1);
        }
    };
    let (exe_path, exe_args) = if let Some(exe) = args.get(i).cloned() {
        (exe, args[i + 1..].to_vec())
    } else {
        // No executable named: the broker launches the profile's `default_exe`,
        // expanding its variables against the caller's real directories.
        let parsed = match holt_policy::Profile::from_toml(&profile_toml) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: invalid profile '{profile_path}': {e}");
                process::exit(1);
            }
        };
        if parsed
            .default_exe
            .as_deref()
            .is_none_or(|exe| exe.trim().is_empty())
        {
            eprintln!("error: target executable path is required (or set default_exe in profile)");
            usage();
        }
        (String::new(), Vec::new())
    };

    BrokerRequest::Run {
        profile_toml,
        exe_path,
        args: exe_args,
        cwd,
        wait,
    }
}

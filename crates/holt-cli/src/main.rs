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
    let mut pipe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(BROKER_PIPE_NAME)
        .map_err(|e| format!("failed to connect to {BROKER_PIPE_NAME}: {e}"))?;
    write_frame(&mut pipe, req).map_err(|e| format!("failed to write RPC request: {e}"))?;
    read_frame(&mut pipe).map_err(|e| format!("failed to read RPC response: {e}"))
}

#[cfg(not(windows))]
fn send_rpc(_req: &BrokerRequest) -> Result<BrokerResponse, String> {
    Err("holt CLI requires Windows with holt-svc running".to_string())
}

fn usage() -> ! {
    eprintln!(
        "Usage:\n  holt ping\n  holt ps\n  holt stats <box-id>\n  holt kill <box-id>\n  holt run --profile <file.toml> [--no-wait] [--cwd <dir>] -- <exe> [args...]"
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
    };

    let req = match cmd {
        "ping" => BrokerRequest::Ping,
        "ps" => BrokerRequest::List,
        "stats" => {
            let Some(id) = args.get(1) else { usage() };
            BrokerRequest::Stats {
                box_id_hex: id.clone(),
            }
        }
        "kill" => {
            let Some(id) = args.get(1) else { usage() };
            BrokerRequest::Kill {
                box_id_hex: id.clone(),
            }
        }
        "run" => parse_run_args(&args[1..]),
        _ => usage(),
    };

    match send_rpc(&req) {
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
    let Some(exe_path) = args.get(i).cloned() else {
        eprintln!("error: target executable path is required");
        usage();
    };
    let exe_args = args[i + 1..].to_vec();
    let profile_toml = match fs::read_to_string(&profile_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read profile '{profile_path}': {e}");
            process::exit(1);
        }
    };

    BrokerRequest::Run {
        profile_toml,
        exe_path,
        args: exe_args,
        cwd,
        wait,
    }
}

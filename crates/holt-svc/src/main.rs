#![deny(unsafe_op_in_unsafe_fn)]

fn main() {
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.first().map(String::as_str) == Some("--desktop-host") {
            if let (Some(desk), Some(owner_sid), Some(ready), Some(stop)) =
                (args.get(1), args.get(2), args.get(3), args.get(4))
            {
                if let Err(e) = holt_svc::desktop::run_desktop_host(desk, owner_sid, ready, stop) {
                    eprintln!("holt-svc desktop-host error: {e}");
                    std::process::exit(1);
                }
                return;
            }
            std::process::exit(2);
        }
        let foreground = args.iter().any(|a| a == "--foreground");
        let res = if foreground {
            holt_svc::service::run_foreground()
        } else {
            holt_svc::service::run_as_service()
        };
        if let Err(e) = res {
            eprintln!("holt-svc error: {e}");
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        eprintln!("holt-svc is a Windows LocalSystem service.");
        std::process::exit(1);
    }
}

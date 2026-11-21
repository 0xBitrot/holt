#![deny(unsafe_op_in_unsafe_fn)]

fn main() {
    #[cfg(windows)]
    {
        let foreground = std::env::args().any(|a| a == "--foreground");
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

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use tracing_subscriber::EnvFilter;
use vault_daemon::native_messaging::{
    handle_native_request, read_native_message, write_native_message,
};
use vault_daemon::session::SessionManager;

#[cfg(target_os = "linux")]
fn disable_core_dumps() {
    // PR_SET_DUMPABLE = 4; prevents OS core dumps and ptrace attachment by non-root processes.
    const PR_SET_DUMPABLE: std::os::raw::c_int = 4;
    extern "C" {
        fn prctl(
            option: std::os::raw::c_int,
            arg2: std::os::raw::c_ulong,
            arg3: std::os::raw::c_ulong,
            arg4: std::os::raw::c_ulong,
            arg5: std::os::raw::c_ulong,
        ) -> std::os::raw::c_int;
    }
    unsafe {
        let _ = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(not(target_os = "linux"))]
fn disable_core_dumps() {}

#[tokio::main]
async fn main() {
    disable_core_dumps();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(io::stderr)
        .init();

    let args: Vec<String> = std::env::args().collect();
    let vault_path = std::env::var_os("PANGOLIN_VAULT_PATH").map(PathBuf::from);
    let session = SessionManager::with_vault_path(Duration::from_secs(900), vault_path);

    if args.iter().any(|a| a == "--native-messaging") {
        let mut stdin = io::stdin().lock();
        let mut stdout = io::stdout().lock();
        while let Ok(Some(req)) = read_native_message(&mut stdin) {
            let resp = handle_native_request(&session, req);
            if write_native_message(&mut stdout, &resp).is_err() {
                break;
            }
        }
        return;
    }

    tracing::info!("Pangolin vault-daemon started (auto-lock: 900s)");
    let mut interval = tokio::time::interval(Duration::from_secs(10));
    loop {
        interval.tick().await;
        if session.check_inactivity() {
            tracing::info!("Vault auto-locked due to inactivity");
        }
    }
}

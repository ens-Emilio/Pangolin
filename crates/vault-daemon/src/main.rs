use std::io;
use std::time::Duration;

use tracing_subscriber::EnvFilter;
use vault_daemon::native_messaging::{
    handle_native_request, read_native_message, write_native_message,
};
use vault_daemon::session::SessionManager;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let args: Vec<String> = std::env::args().collect();
    let session = SessionManager::new(Duration::from_secs(900));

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

use std::net::SocketAddr;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use opaque_ke::ServerSetup;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use vault_core::auth::SyncAuthSuite;

use sync_server::{auth::JwtConfig, build_router, db::Database, AppState};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let db_path = std::env::var("PANGOLIN_DB_PATH").unwrap_or_else(|_| "pangolin-sync.db".into());
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "--generate-opaque-setup" => {
            println!("{}", B64.encode(ServerSetup::<SyncAuthSuite>::new(&mut OsRng).serialize()));
            return;
        }
        [cmd, email] if cmd == "--issue-legacy-enrollment" => {
            let mut random = [0u8; 32];
            OsRng.fill_bytes(&mut random);
            let code = B64.encode(random);
            let digest = Sha256::digest(code.as_bytes());
            let db = Database::open(&db_path).expect("failed to open sqlite database");
            let issued = db.issue_legacy_enrollment(
                &email.trim().to_lowercase(), &digest, chrono::Utc::now().timestamp() + 900,
            ).expect("failed to issue an enrollment code");
            assert!(issued, "account does not exist or already uses OPAQUE");
            println!("{code}");
            return;
        }
        [] => {}
        _ => panic!("unknown command"),
    }
    let setup = std::env::var("PANGOLIN_OPAQUE_SETUP").expect("PANGOLIN_OPAQUE_SETUP must be set");
    let setup_bytes = B64.decode(setup.trim()).expect("invalid OPAQUE setup encoding");
    let setup = ServerSetup::<SyncAuthSuite>::deserialize(&setup_bytes)
        .expect("invalid OPAQUE setup");

    let jwt_secret = std::env::var("PANGOLIN_JWT_SECRET")
        .expect("PANGOLIN_JWT_SECRET must be set");
    assert!(
        jwt_secret.trim().len() >= 32
            && jwt_secret != "dev-only-change-in-production-secret-key"
            && jwt_secret != "change-me-in-production-32bytes",
        "PANGOLIN_JWT_SECRET must be a private random secret of at least 32 bytes"
    );
    let bind_addr: SocketAddr = std::env::var("PANGOLIN_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .expect("invalid PANGOLIN_BIND_ADDR");

    let db = Database::open(&db_path).expect("failed to open sqlite database");
    let state = AppState::new(db, JwtConfig { secret: jwt_secret }, setup);

    let app = build_router(state);
    tracing::info!("Pangolin sync-server listening on {}", bind_addr);
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app)
        .await
        .expect("sync-server exited with error");
}

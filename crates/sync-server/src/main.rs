use std::net::SocketAddr;

use sync_server::{auth::JwtConfig, build_router, db::Database, AppState};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let db_path = std::env::var("PANGOLIN_DB_PATH").unwrap_or_else(|_| "pangolin-sync.db".into());
    let jwt_secret = std::env::var("PANGOLIN_JWT_SECRET")
        .unwrap_or_else(|_| "dev-only-change-in-production-secret-key".into());
    let bind_addr: SocketAddr = std::env::var("PANGOLIN_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .expect("invalid PANGOLIN_BIND_ADDR");

    let db = Database::open(&db_path).expect("failed to open sqlite database");
    let state = AppState {
        db,
        jwt: JwtConfig { secret: jwt_secret },
    };

    let app = build_router(state);
    tracing::info!("Pangolin sync-server listening on {}", bind_addr);
    let listener = tokio::net::TcpListener::bind(bind_addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

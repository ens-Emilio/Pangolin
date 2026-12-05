pub mod auth;
mod opaque_auth;
pub mod db;
pub mod enterprise;
pub mod teams;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use data_encoding::BASE32_NOPAD;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use uuid::Uuid;
use vault_core::{compute_totp, TotpAlgorithm, TotpConfig};

use crate::auth::{AuthUser, FromRef, JwtConfig};
use crate::opaque_auth::{AuthExchanges, challenge, login, register, registration_start};
use crate::db::{Database, StoredSyncItem, SyncConflict};

#[derive(Clone, Default)]
pub struct RateLimiter {
    hits: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
}

impl RateLimiter {
    pub fn check(&self, key: &str, max_per_minute: usize) -> bool {
        let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let window = Duration::from_secs(60);
        map.retain(|_, entry| {
            entry.retain(|t| now.duration_since(*t) < window);
            !entry.is_empty()
        });
        let entry = map.entry(key.to_string()).or_default();
        if entry.len() >= max_per_minute {
            return false;
        }
        entry.push(now);
        true
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub jwt: JwtConfig,
    exchanges: AuthExchanges,
    rate_limiter: RateLimiter,
}

impl AppState {
    pub fn new(
        db: Database,
        jwt: JwtConfig,
        setup: opaque_ke::ServerSetup<vault_core::auth::SyncAuthSuite>,
    ) -> Self {
        Self { db, jwt, exchanges: AuthExchanges::new(setup), rate_limiter: RateLimiter::default() }
    }
}

impl FromRef<AppState> for JwtConfig {
    fn from_ref(input: &AppState) -> Self {
        input.jwt.clone()
    }
}

#[derive(Debug, Serialize)]
pub struct TotpSetupResponse {
    pub secret_b32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Deserialize)]
pub struct TotpEnableRequest {
    pub code: String,
    pub current_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PullQuery {
    #[serde(default)]
    pub since_revision: i64,
    pub cursor: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct PullResponse {
    pub items: Vec<StoredSyncItem>,
    pub next_cursor: i64,
}

#[derive(Debug, Deserialize)]
pub struct PushRequest {
    pub items: Vec<StoredSyncItem>,
}

#[derive(Debug, Serialize)]
pub struct PushResponse {
    pub accepted: Vec<StoredSyncItem>,
    pub conflicts: Vec<SyncConflict>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/v1/enterprise/capabilities", get(enterprise_capabilities))
        .route("/api/v1/auth/register/start", post(registration_start))
        .route("/api/v1/auth/register", post(register))
        .route("/api/v1/auth/challenge", post(challenge))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/totp/setup", post(totp_setup))
        .route("/api/v1/auth/totp/enable", post(totp_enable))
        .route("/api/v1/auth/webauthn/register", post(webauthn_register))
        .route("/api/v1/auth/webauthn/credentials", get(webauthn_list))
        .route("/api/v1/send", post(create_send_route))
        .route("/api/v1/send/:id", get(consume_send_route))
        .route("/api/v1/devices", get(list_devices_route).post(register_device_route))
        .route("/api/v1/teams", get(list_teams_route).post(create_team_route))
        .route("/api/v1/auth/oidc/config", get(oidc_config_route))
        .route("/api/v1/emergency", get(list_emergency_route).post(add_emergency_route))
        .route("/api/v1/sync", get(pull_sync).post(push_sync))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn metrics(State(state): State<AppState>) -> String {
    let tracked = state.rate_limiter.hits.lock().unwrap_or_else(|e| e.into_inner()).len();
    enterprise::render_prometheus_metrics(0, tracked)
}

async fn enterprise_capabilities() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "collections_x25519": true,
        "send_pro": true,
        "emergency_access": true,
        "hash_chained_audit_log": true,
        "device_session_revocation": true,
        "storage_backends": ["sqlite", "postgres", "s3", "webdav", "lan_p2p"]
    }))
}

fn valid_totp(secret: &str, code: &str, now: u64) -> bool {
    use subtle::ConstantTimeEq;

    let config = TotpConfig {
        secret_base32: secret.to_string(),
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    };
    [now.saturating_sub(30), now, now + 30].into_iter().any(|timestamp| {
        compute_totp(&config, timestamp)
            .is_ok_and(|expected| bool::from(expected.as_bytes().ct_eq(code.as_bytes())))
    })
}

async fn totp_setup(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<TotpSetupResponse>, (StatusCode, String)> {
    let mut raw = [0u8; 20];
    OsRng.fill_bytes(&mut raw);
    let secret_b32 = BASE32_NOPAD.encode(&raw);
    state
        .db
        .set_pending_totp(&claims.sub, &secret_b32, Utc::now().timestamp() + 600)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let otpauth_uri = format!(
        "otpauth://totp/Pangolin:{}?secret={}&issuer=Pangolin&digits=6&period=30",
        claims.email, secret_b32
    );
    Ok(Json(TotpSetupResponse {
        secret_b32,
        otpauth_uri,
    }))
}

async fn totp_enable(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<TotpEnableRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    if !state.rate_limiter.check(&format!("totp-change:{}", claims.sub), 5) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "too many TOTP confirmation attempts".into()));
    }
    let user = state
        .db
        .get_user_by_id(&claims.sub)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;

    let now = Utc::now().timestamp();
    let pending = state.db.pending_totp(&claims.sub, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::BAD_REQUEST, "totp setup missing or expired".into()))?;

    if user.totp_enabled {
        let current = user.totp_secret_b32.as_deref()
            .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "missing active totp secret".into()))?;
        if !req.current_code.as_deref().is_some_and(|code| valid_totp(current, code, now as u64)) {
            return Err((StatusCode::UNAUTHORIZED, "current totp code required".into()));
        }
    }
    if !valid_totp(&pending, &req.code, now as u64) {
        return Err((StatusCode::UNAUTHORIZED, "invalid pending totp code".into()));
    }

    if !state.db.confirm_totp(&user, &pending, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        return Err((StatusCode::CONFLICT, "totp setup changed".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn pull_sync(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Query(query): Query<PullQuery>,
) -> Result<Json<PullResponse>, (StatusCode, String)> {
    if query.since_revision != 0 || query.cursor.is_some_and(|cursor| cursor < 0) {
        return Err((StatusCode::BAD_REQUEST, "use the server-provided cursor, starting at zero".into()));
    }
    let (items, next_cursor) = state
        .db
        .pull_items(&claims.sub, query.cursor.unwrap_or_default())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(PullResponse { items, next_cursor }))
}

async fn push_sync(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<PushRequest>,
) -> Result<Json<PushResponse>, (StatusCode, String)> {
    if req.items.iter().any(|item| item.revision <= 0 || item.revision == i64::MAX) {
        return Err((StatusCode::BAD_REQUEST, "invalid item revision".into()));
    }
    let (accepted, conflicts) = state
        .db
        .push_items(&claims.sub, &req.items)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(PushResponse {
        accepted,
        conflicts,
    }))
}

#[derive(Debug, Deserialize)]
pub struct WebAuthnRegisterRequest {
    pub label: String,
    pub credential_id_b64: String,
    pub public_key_b64: String,
}

async fn webauthn_register(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<WebAuthnRegisterRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    state
        .db
        .add_webauthn_credential(
            &id,
            &claims.sub,
            &req.label,
            &req.credential_id_b64,
            &req.public_key_b64,
            &now,
        )
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": id, "label": req.label })),
    ))
}

async fn webauthn_list(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<Vec<crate::db::WebAuthnCredentialRecord>>, (StatusCode, String)> {
    let creds = state
        .db
        .list_webauthn_credentials(&claims.sub)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(creds))
}

#[derive(Debug, Deserialize)]
pub struct CreateSendRequest {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub expires_at: i64,
    pub max_views: i64,
}

async fn create_send_route(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<CreateSendRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    state
        .db
        .create_send(
            &id,
            &claims.sub,
            &req.nonce_b64,
            &req.ciphertext_b64,
            req.expires_at,
            req.max_views,
            &now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

async fn consume_send_route(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::SendRecord>, (StatusCode, String)> {
    let now = Utc::now().timestamp();
    let rec = state
        .db
        .consume_send(&id, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "send expired or not found".to_string()))?;
    Ok(Json(rec))
}

#[derive(Debug, Deserialize)]
pub struct RegisterDeviceRequest {
    pub device_name: String,
    pub platform: String,
}

async fn register_device_route(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<RegisterDeviceRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    state
        .db
        .register_device(&id, &claims.sub, &req.device_name, &req.platform, &now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

async fn list_devices_route(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<Vec<crate::db::DeviceRecord>>, (StatusCode, String)> {
    let list = state
        .db
        .list_devices(&claims.sub)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(list))
}

#[derive(Debug, Deserialize)]
pub struct CreateTeamRequest {
    pub name: String,
}

async fn create_team_route(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<CreateTeamRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    state
        .db
        .create_team(&id, &req.name, &claims.sub, &now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id, "name": req.name }))))
}

async fn list_teams_route(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<Vec<crate::db::TeamRecord>>, (StatusCode, String)> {
    let list = state
        .db
        .list_teams(&claims.sub)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(list))
}

#[derive(Debug, Deserialize)]
pub struct AddEmergencyRequest {
    pub grantee_email: String,
    pub wait_hours: i64,
}

async fn add_emergency_route(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<AddEmergencyRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    state
        .db
        .add_emergency_access(&id, &claims.sub, &req.grantee_email, req.wait_hours, &now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

async fn list_emergency_route(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<Vec<crate::db::EmergencyRecord>>, (StatusCode, String)> {
    let list = state
        .db
        .list_emergency_access(&claims.sub)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(list))
}

async fn oidc_config_route() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "oidc_supported": true,
        "scim_supported": true,
        "zero_knowledge_key_custody": "client_only"
    }))
}

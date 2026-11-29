pub mod auth;
pub mod db;
pub mod srp;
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
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use data_encoding::BASE32_NOPAD;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use uuid::Uuid;
use vault_core::{compute_totp, TotpAlgorithm, TotpConfig};

use crate::auth::{verify_zk_challenge_proof, AuthUser, FromRef, JwtConfig};
use crate::db::{Database, StoredSyncItem, SyncConflict, UserRecord};

#[derive(Clone, Default)]
pub struct RateLimiter {
    hits: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
}

impl RateLimiter {
    pub fn check(&self, key: &str, max_per_minute: usize) -> bool {
        let mut map = self.hits.lock().unwrap();
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let entry = map.entry(key.to_string()).or_default();
        entry.retain(|t| now.duration_since(*t) < window);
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
}

impl FromRef<AppState> for JwtConfig {
    fn from_ref(input: &AppState) -> Self {
        input.jwt.clone()
    }
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub salt_b64: String,
    pub kdf_params_json: String,
    pub auth_verifier_b64: String,
    pub wrapped_vault_key_json: String,
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub user_id: String,
}

#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub nonce_b64: String,
    pub salt_b64: String,
    pub kdf_params_json: String,
    pub totp_required: bool,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub challenge_id: String,
    pub proof_b64: String,
    pub totp_code: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub wrapped_vault_key_json: String,
}

#[derive(Debug, Serialize)]
pub struct TotpSetupResponse {
    pub secret_b32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Deserialize)]
pub struct TotpEnableRequest {
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct PullQuery {
    #[serde(default)]
    pub since_revision: i64,
}

#[derive(Debug, Serialize)]
pub struct PullResponse {
    pub items: Vec<StoredSyncItem>,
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

async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), (StatusCode, String)> {
    let user_id = Uuid::new_v4().to_string();
    let user = UserRecord {
        id: user_id.clone(),
        email: req.email.trim().to_lowercase(),
        salt_b64: req.salt_b64,
        kdf_params_json: req.kdf_params_json,
        auth_verifier_b64: req.auth_verifier_b64,
        wrapped_vault_key_json: req.wrapped_vault_key_json,
        totp_secret_b32: None,
        totp_enabled: false,
    };
    state
        .db
        .create_user(&user, &Utc::now().to_rfc3339())
        .map_err(|e| (StatusCode::CONFLICT, format!("registration failed: {e}")))?;

    Ok((StatusCode::CREATED, Json(RegisterResponse { user_id })))
}

async fn challenge(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, (StatusCode, String)> {
    let email = req.email.trim().to_lowercase();
    let user = state
        .db
        .get_user_by_email(&email)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;

    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let nonce_b64 = B64.encode(nonce);
    let challenge_id = Uuid::new_v4().to_string();
    let expires_at = Utc::now().timestamp() + 120;

    state
        .db
        .store_challenge(&challenge_id, &user.id, &nonce_b64, expires_at)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(ChallengeResponse {
        challenge_id,
        nonce_b64,
        salt_b64: user.salt_b64,
        kdf_params_json: user.kdf_params_json,
        totp_required: user.totp_enabled,
    }))
}

async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, (StatusCode, String)> {
    let (user_id, nonce_b64, expires_at) = state
        .db
        .take_challenge(&req.challenge_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::UNAUTHORIZED, "invalid challenge".into()))?;

    if Utc::now().timestamp() > expires_at {
        return Err((StatusCode::UNAUTHORIZED, "challenge expired".into()));
    }

    let user = state
        .db
        .get_user_by_id(&user_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::UNAUTHORIZED, "user not found".into()))?;

    if !verify_zk_challenge_proof(&user.auth_verifier_b64, &nonce_b64, &req.proof_b64) {
        return Err((StatusCode::UNAUTHORIZED, "invalid credentials".into()));
    }

    if user.totp_enabled {
        let code = req
            .totp_code
            .as_deref()
            .ok_or((StatusCode::UNAUTHORIZED, "totp code required".into()))?;
        let secret = user
            .totp_secret_b32
            .as_deref()
            .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "missing totp secret".into()))?;
        let now = Utc::now().timestamp() as u64;
        let cfg = TotpConfig {
            secret_base32: secret.to_string(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        let valid = [now.saturating_sub(30), now, now + 30]
            .into_iter()
            .any(|t| compute_totp(&cfg, t).map(|c| c == code).unwrap_or(false));
        if !valid {
            return Err((StatusCode::UNAUTHORIZED, "invalid totp code".into()));
        }
    }

    let token = state
        .jwt
        .issue_token(&user.id, &user.email)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(LoginResponse {
        token,
        wrapped_vault_key_json: user.wrapped_vault_key_json,
    }))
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
        .set_user_totp(&claims.sub, &secret_b32, false)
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
    let user = state
        .db
        .get_user_by_id(&claims.sub)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;

    let secret = user
        .totp_secret_b32
        .ok_or((StatusCode::BAD_REQUEST, "totp not initialized".into()))?;
    let now = Utc::now().timestamp() as u64;
    let cfg = TotpConfig {
        secret_base32: secret.clone(),
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    };
    let expected = compute_totp(&cfg, now).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if expected != req.code {
        return Err((StatusCode::UNAUTHORIZED, "invalid totp code".into()));
    }

    state
        .db
        .set_user_totp(&claims.sub, &secret, true)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn pull_sync(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Query(query): Query<PullQuery>,
) -> Result<Json<PullResponse>, (StatusCode, String)> {
    let items = state
        .db
        .pull_items(&claims.sub, query.since_revision)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(PullResponse { items }))
}

async fn push_sync(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<PushRequest>,
) -> Result<Json<PushResponse>, (StatusCode, String)> {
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

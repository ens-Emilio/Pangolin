use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{extract::State, http::StatusCode, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vault_core::auth::SyncAuthSuite;

use crate::{db::UserRecord, valid_totp, AppState};

const RECORD_PREFIX: &str = "opaque-v1:";
const CHALLENGE_TTL: Duration = Duration::from_secs(120);

type ApiError = (StatusCode, String);
type LoginState = ServerLogin<SyncAuthSuite>;

struct PendingLogin {
    state: LoginState,
    user_id: Option<String>,
    started_at: Instant,
}

#[derive(Clone)]
pub(crate) struct AuthExchanges {
    setup: Arc<ServerSetup<SyncAuthSuite>>,
    pending: Arc<Mutex<HashMap<Uuid, PendingLogin>>>,
}

impl AuthExchanges {
    pub(crate) fn new(setup: ServerSetup<SyncAuthSuite>) -> Self {
        Self {
            setup: Arc::new(setup),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct RegistrationStart {
    email: String,
    request_b64: String,
}

#[derive(Deserialize)]
pub(crate) struct RegisterRequest {
    email: String,
    upload_b64: String,
    enrollment_code: Option<String>,
    salt_b64: Option<String>,
    kdf_params_json: Option<String>,
    wrapped_vault_key_json: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ChallengeRequest {
    email: String,
    request_b64: String,
}

#[derive(Deserialize)]
pub(crate) struct LoginRequest {
    challenge_id: Uuid,
    finalization_b64: String,
    totp_code: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct LoginResponse {
    token: String,
    wrapped_vault_key_json: String,
    salt_b64: String,
    kdf_params_json: String,
}

fn bad_message() -> ApiError {
    (
        StatusCode::BAD_REQUEST,
        "invalid authentication request".into(),
    )
}

fn unauthorized() -> ApiError {
    (
        StatusCode::UNAUTHORIZED,
        "invalid or expired credentials".into(),
    )
}

fn limited() -> ApiError {
    (
        StatusCode::TOO_MANY_REQUESTS,
        "too many authentication requests".into(),
    )
}

fn internal(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "sync authentication storage error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "authentication unavailable".into(),
    )
}

fn normalize(email: &str) -> Result<String, ApiError> {
    let email = email.trim().to_lowercase();
    if email.len() > 254 || !email.contains('@') || email.contains(char::is_whitespace) {
        return Err(bad_message());
    }
    Ok(email)
}

pub(crate) async fn registration_start(
    State(state): State<AppState>,
    Json(req): Json<RegistrationStart>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let email = normalize(&req.email)?;
    if !state.rate_limiter.check("registration-start", 120) {
        return Err(limited());
    }
    let decoded = B64.decode(&req.request_b64).map_err(|_| bad_message())?;
    let request = RegistrationRequest::deserialize(&decoded).map_err(|_| bad_message())?;
    let response = ServerRegistration::<SyncAuthSuite>::start(
        &state.exchanges.setup,
        request,
        email.as_bytes(),
    )
    .map_err(|_| bad_message())?;
    Ok(Json(
        serde_json::json!({ "response_b64": B64.encode(response.message.serialize()) }),
    ))
}

pub(crate) async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let email = normalize(&req.email)?;
    if !state.rate_limiter.check("registration-finish", 120) {
        return Err(limited());
    }
    let decoded = B64.decode(&req.upload_b64).map_err(|_| bad_message())?;
    let upload = RegistrationUpload::deserialize(&decoded).map_err(|_| bad_message())?;
    let record = ServerRegistration::<SyncAuthSuite>::finish(upload);
    let record = format!("{RECORD_PREFIX}{}", B64.encode(record.serialize()));
    if let Some(code) = req.enrollment_code {
        let digest = Sha256::digest(code.as_bytes());
        let user_id = state
            .db
            .enroll_legacy_user(&email, &digest, &record, Utc::now().timestamp())
            .map_err(internal)?
            .ok_or_else(unauthorized)?;
        return Ok((
            StatusCode::CREATED,
            Json(serde_json::json!({ "user_id": user_id })),
        ));
    }
    let user_id = Uuid::new_v4().to_string();
    let user = UserRecord {
        id: user_id.clone(),
        email,
        salt_b64: req.salt_b64.ok_or_else(bad_message)?,
        kdf_params_json: req.kdf_params_json.ok_or_else(bad_message)?,
        auth_verifier_b64: record,
        wrapped_vault_key_json: req.wrapped_vault_key_json.ok_or_else(bad_message)?,
        totp_secret_b32: None,
        totp_enabled: false,
    };
    state
        .db
        .create_user(&user, &Utc::now().to_rfc3339())
        .map_err(|error| match error {
            rusqlite::Error::SqliteFailure(failure, _)
                if failure.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                (StatusCode::CONFLICT, "account already registered".into())
            }
            error => internal(error),
        })?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "user_id": user_id })),
    ))
}

pub(crate) async fn challenge(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let email = normalize(&req.email)?;
    if !state.rate_limiter.check("login-global", 120)
        || !state.rate_limiter.check(&format!("login:{email}"), 10)
    {
        return Err(limited());
    }
    let decoded = B64.decode(&req.request_b64).map_err(|_| bad_message())?;
    let request = CredentialRequest::deserialize(&decoded).map_err(|_| bad_message())?;
    let user = state.db.get_user_by_email(&email).map_err(internal)?;
    let record = user
        .as_ref()
        .and_then(|user| user.auth_verifier_b64.strip_prefix(RECORD_PREFIX))
        .map(|raw| {
            let bytes = B64.decode(raw).map_err(internal)?;
            ServerRegistration::<SyncAuthSuite>::deserialize(&bytes).map_err(internal)
        })
        .transpose()?;
    let user_id = user.filter(|_| record.is_some()).map(|user| user.id);
    let exchange = ServerLogin::start(
        &mut OsRng,
        &state.exchanges.setup,
        record,
        request,
        email.as_bytes(),
        ServerLoginParameters::default(),
    )
    .map_err(|_| bad_message())?;
    let challenge_id = Uuid::new_v4();
    let mut pending = state
        .exchanges
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    pending.retain(|_, entry| entry.started_at.elapsed() < CHALLENGE_TTL);
    pending.insert(
        challenge_id,
        PendingLogin {
            state: exchange.state,
            user_id,
            started_at: Instant::now(),
        },
    );
    Ok(Json(serde_json::json!({
        "challenge_id": challenge_id,
        "response_b64": B64.encode(exchange.message.serialize())
    })))
}

pub(crate) async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let pending = state
        .exchanges
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&req.challenge_id)
        .filter(|entry| entry.started_at.elapsed() < CHALLENGE_TTL)
        .ok_or_else(unauthorized)?;
    let decoded = B64
        .decode(&req.finalization_b64)
        .map_err(|_| unauthorized())?;
    let finalization = CredentialFinalization::deserialize(&decoded).map_err(|_| unauthorized())?;
    pending
        .state
        .finish(finalization, ServerLoginParameters::default())
        .map_err(|_| unauthorized())?;
    let user_id = pending.user_id.ok_or_else(unauthorized)?;
    let user = state
        .db
        .get_user_by_id(&user_id)
        .map_err(internal)?
        .ok_or_else(unauthorized)?;

    if user.totp_enabled {
        let code = req
            .totp_code
            .as_deref()
            .ok_or((StatusCode::UNAUTHORIZED, "totp code required".into()))?;
        let secret = user.totp_secret_b32.as_deref().ok_or_else(unauthorized)?;
        if !valid_totp(secret, code, Utc::now().timestamp() as u64) {
            return Err(unauthorized());
        }
    }
    let token = state
        .jwt
        .issue_token(&user.id, &user.email)
        .map_err(internal)?;
    Ok(Json(LoginResponse {
        token,
        wrapped_vault_key_json: user.wrapped_vault_key_json,
        salt_b64: user.salt_b64,
        kdf_params_json: user.kdf_params_json,
    }))
}

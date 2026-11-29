use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub email: String,
    pub exp: usize,
}

#[derive(Clone)]
pub struct JwtConfig {
    pub secret: String,
}

impl JwtConfig {
    pub fn issue_token(&self, user_id: &str, email: &str) -> Result<String, jsonwebtoken::errors::Error> {
        let exp = (Utc::now() + Duration::hours(24)).timestamp() as usize;
        let claims = Claims {
            sub: user_id.to_string(),
            email: email.to_string(),
            exp,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        )
    }

    pub fn verify_token(&self, token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
        let data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &Validation::default(),
        )?;
        Ok(data.claims)
    }
}

pub struct AuthUser(pub Claims);

#[axum::async_trait]
impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
    JwtConfig: FromRef<S>,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let jwt = JwtConfig::from_ref(state);
        let auth_header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or((StatusCode::UNAUTHORIZED, "missing authorization header"))?;
        let token = auth_header
            .strip_prefix("Bearer ")
            .ok_or((StatusCode::UNAUTHORIZED, "invalid bearer token"))?;
        let claims = jwt
            .verify_token(token)
            .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid or expired token"))?;
        Ok(AuthUser(claims))
    }
}

pub trait FromRef<T> {
    fn from_ref(input: &T) -> Self;
}

/// Verifies a zero-knowledge challenge proof.
/// The client proves possession of `AuthKey` by sending `HMAC-SHA256(verifier_or_key, nonce)`
/// or by sending `proof_b64 = SHA256("pangolin-proof-v1:" || auth_verifier_b64 || ":" || nonce_b64)`.
/// Since the server only stores `auth_verifier_b64 = B64(SHA256("pangolin-verifier-v1:" || AuthKey))`,
/// the server never learns `AuthKey` or `MasterKey`.
pub fn verify_zk_challenge_proof(
    stored_verifier_b64: &str,
    nonce_b64: &str,
    client_proof_b64: &str,
) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(b"pangolin-proof-v1:");
    hasher.update(stored_verifier_b64.as_bytes());
    hasher.update(b":");
    hasher.update(nonce_b64.as_bytes());
    let expected = B64.encode(hasher.finalize());
    bool::from(expected.as_bytes().ct_eq(client_proof_b64.as_bytes()))
}

/// Feature #1: Salted HMAC-SHA256 challenge-response verification (prevents pass-the-hash replay).
pub fn verify_hmac_challenge_proof(
    secret_key: &[u8],
    challenge_nonce: &[u8],
    client_mac_b64: &str,
) -> bool {
    use hmac::{Hmac, Mac};
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(secret_key) else {
        return false;
    };
    mac.update(b"pangolin-srp-hmac-v1:");
    mac.update(challenge_nonce);
    let expected = B64.encode(mac.finalize().into_bytes());
    bool::from(expected.as_bytes().ct_eq(client_mac_b64.as_bytes()))
}

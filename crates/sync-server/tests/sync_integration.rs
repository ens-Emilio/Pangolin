use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sync_server::{auth::JwtConfig, build_router, db::Database, AppState};
use tower::ServiceExt;
use vault_core::{
    compute_totp, derive_key_bundle, generate_salt, EncryptedItem, KdfParams, LoginData,
    TotpAlgorithm, TotpConfig, VaultItem, VaultKey,
};

fn test_app() -> axum::Router {
    let db = Database::open(":memory:").unwrap();
    let state = AppState {
        db,
        jwt: JwtConfig {
            secret: "test-jwt-secret".into(),
        },
    };
    build_router(state)
}

async fn json_body(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn client_proof(verifier_b64: &str, nonce_b64: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pangolin-proof-v1:");
    hasher.update(verifier_b64.as_bytes());
    hasher.update(b":");
    hasher.update(nonce_b64.as_bytes());
    B64.encode(hasher.finalize())
}

#[tokio::test]
async fn test_zk_register_login_incremental_sync_and_conflict() {
    let app = test_app();
    let salt = generate_salt();
    let params = KdfParams::test_fast();
    let bundle = derive_key_bundle(b"alice-master-pw", &salt, params).unwrap();
    let vk = VaultKey::generate();
    let wrapped = vk.wrap(&bundle.master_encryption_key).unwrap();
    let verifier_b64 = bundle.auth_key.registration_verifier_b64();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "email": "alice@example.com",
                        "salt_b64": B64.encode(salt),
                        "kdf_params_json": serde_json::to_string(&params).unwrap(),
                        "auth_verifier_b64": verifier_b64,
                        "wrapped_vault_key_json": serde_json::to_string(&wrapped).unwrap()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/challenge")
                .header("content-type", "application/json")
                .body(Body::from(json!({"email": "alice@example.com"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ch = json_body(res).await;
    let challenge_id = ch["challenge_id"].as_str().unwrap().to_string();
    let nonce_b64 = ch["nonce_b64"].as_str().unwrap().to_string();

    let proof = client_proof(&verifier_b64, &nonce_b64);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "challenge_id": challenge_id,
                        "proof_b64": proof
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let login_data = json_body(res).await;
    let token = login_data["token"].as_str().unwrap().to_string();

    let item = VaultItem::new_login(
        "Example",
        LoginData {
            username: "alice".into(),
            password: "Str0ng!Password".into(),
            urls: vec!["https://example.com".into()],
            totp_secret: None,
            notes: None,
        },
    );
    let enc = EncryptedItem::encrypt(&item, &vk).unwrap();
    let blob = serde_json::to_string(&enc).unwrap();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/sync")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "items": [{
                            "id": item.id.to_string(),
                            "revision": 1,
                            "updated_at": item.updated_at.to_rfc3339(),
                            "deleted": false,
                            "encrypted_blob": blob
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let push1 = json_body(res).await;
    assert_eq!(push1["accepted"].as_array().unwrap().len(), 1);
    assert_eq!(push1["conflicts"].as_array().unwrap().len(), 0);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/sync")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "items": [{
                            "id": item.id.to_string(),
                            "revision": 1,
                            "updated_at": item.updated_at.to_rfc3339(),
                            "deleted": false,
                            "encrypted_blob": blob
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let push2 = json_body(res).await;
    assert_eq!(push2["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(push2["conflicts"][0]["expected_revision"], 2);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/sync?since_revision=0")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let pulled = json_body(res).await;
    assert_eq!(pulled["items"].as_array().unwrap().len(), 1);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/totp/setup")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let totp_setup = json_body(res).await;
    let secret_b32 = totp_setup["secret_b32"].as_str().unwrap();
    let code = compute_totp(
        &TotpConfig {
            secret_base32: secret_b32.into(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        },
        chrono::Utc::now().timestamp() as u64,
    )
    .unwrap();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/totp/enable")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
}

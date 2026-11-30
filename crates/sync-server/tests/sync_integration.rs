use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use http_body_util::BodyExt;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse, ServerSetup,
};
use rand::rngs::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sync_server::{
    auth::JwtConfig,
    build_router,
    db::{Database, UserRecord},
    AppState,
};
use tower::ServiceExt;
use vault_core::auth::SyncAuthSuite;
use vault_core::{
    compute_totp, derive_key_bundle, generate_salt, EncryptedItem, KdfParams, LoginData,
    TotpAlgorithm, TotpConfig, VaultItem, VaultKey,
};

fn test_app() -> axum::Router {
    let db = Database::open(":memory:").unwrap();
    build_router(AppState::new(
        db,
        JwtConfig {
            secret: "test-jwt-secret".into(),
        },
        ServerSetup::new(&mut OsRng),
    ))
}

async fn json_body(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn post_json(app: &axum::Router, uri: &str, body: Value) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn authenticated_post(
    app: &axum::Router,
    uri: &str,
    token: &str,
    body: Value,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn opaque_upload(app: &axum::Router, email: &str, password: &[u8]) -> String {
    let registration = ClientRegistration::<SyncAuthSuite>::start(&mut OsRng, password).unwrap();
    let res = post_json(
        app,
        "/api/v1/auth/register/start",
        json!({
            "email": email,
            "request_b64": B64.encode(registration.message.serialize()),
        }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let response = json_body(res).await;
    let response = B64
        .decode(response["response_b64"].as_str().unwrap())
        .unwrap();
    let response = RegistrationResponse::deserialize(&response).unwrap();
    let upload = registration
        .state
        .finish(
            &mut OsRng,
            password,
            response,
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    B64.encode(upload.message.serialize())
}

#[tokio::test]
async fn test_zk_register_login_incremental_sync_and_conflict() {
    let app = test_app();
    let salt = generate_salt();
    let params = KdfParams::test_fast();
    let bundle = derive_key_bundle(b"alice-master-pw", &salt, params).unwrap();
    let vk = VaultKey::generate();
    let wrapped = vk.wrap(&bundle.master_encryption_key).unwrap();
    let password = b"alice-master-pw";
    let email = "alice@example.com";
    let upload = opaque_upload(&app, email, password).await;
    let res = post_json(
        &app,
        "/api/v1/auth/register",
        json!({
            "email": email,
            "upload_b64": upload,
            "salt_b64": B64.encode(salt),
            "kdf_params_json": serde_json::to_string(&params).unwrap(),
            "wrapped_vault_key_json": serde_json::to_string(&wrapped).unwrap(),
        }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);

    let login = ClientLogin::<SyncAuthSuite>::start(&mut OsRng, password).unwrap();
    let res = post_json(
        &app,
        "/api/v1/auth/challenge",
        json!({
            "email": email,
            "request_b64": B64.encode(login.message.serialize()),
        }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let challenge = json_body(res).await;
    let response = B64
        .decode(challenge["response_b64"].as_str().unwrap())
        .unwrap();
    let response = CredentialResponse::deserialize(&response).unwrap();
    let login = login
        .state
        .finish(
            &mut OsRng,
            password,
            response,
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    let body = json!({
        "challenge_id": challenge["challenge_id"],
        "finalization_b64": B64.encode(login.message.serialize()),
    });
    let res = post_json(&app, "/api/v1/auth/login", body.clone()).await;
    assert_eq!(res.status(), StatusCode::OK);
    let login_data = json_body(res).await;
    let token = login_data["token"].as_str().unwrap().to_string();
    assert_eq!(
        post_json(&app, "/api/v1/auth/login", body).await.status(),
        StatusCode::UNAUTHORIZED
    );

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
    let cursor = pulled["next_cursor"].as_i64().unwrap();
    let mut second = item.clone();
    second.id = uuid::Uuid::new_v4();
    let second_blob =
        serde_json::to_string(&EncryptedItem::encrypt(&second, &vk).unwrap()).unwrap();
    let res = authenticated_post(
        &app,
        "/api/v1/sync",
        &token,
        json!({
            "items": [{
                "id": second.id,
                "revision": second.revision,
                "updated_at": second.updated_at,
                "deleted": false,
                "encrypted_blob": second_blob
            }]
        }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let incremental = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/sync?cursor={cursor}"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let incremental = json_body(incremental).await;
    assert_eq!(incremental["items"].as_array().unwrap().len(), 1);
    assert_eq!(incremental["items"][0]["id"], second.id.to_string());
    assert!(incremental["next_cursor"].as_i64().unwrap() > cursor);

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
    let pending =
        json_body(authenticated_post(&app, "/api/v1/auth/totp/setup", &token, json!({})).await)
            .await;
    let pending_code = compute_totp(
        &TotpConfig {
            secret_base32: pending["secret_b32"].as_str().unwrap().into(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        },
        chrono::Utc::now().timestamp() as u64,
    )
    .unwrap();
    let res = authenticated_post(
        &app,
        "/api/v1/auth/totp/enable",
        &token,
        json!({ "code": pending_code }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = authenticated_post(
        &app,
        "/api/v1/auth/totp/enable",
        &token,
        json!({ "code": pending_code, "current_code": code }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn legacy_reenrollment_keeps_the_account_vault_and_mfa() {
    let db = Database::open(":memory:").unwrap();
    let time = chrono::Utc::now();
    let old_account = UserRecord {
        id: uuid::Uuid::new_v4().to_string(),
        email: "legacy@example.com".into(),
        salt_b64: "fixture-salt".into(),
        kdf_params_json: "{}".into(),
        auth_verifier_b64: "legacy-test-record".into(),
        wrapped_vault_key_json: "existing-vault-envelope".into(),
        totp_secret_b32: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
        totp_enabled: true,
    };
    db.create_user(&old_account, &time.to_rfc3339()).unwrap();
    let code = "single-use-test-enrollment";
    assert!(db
        .issue_legacy_enrollment(
            &old_account.email,
            &Sha256::digest(code),
            time.timestamp() + 60
        )
        .unwrap());
    let app = build_router(AppState::new(
        db.clone(),
        JwtConfig {
            secret: "test-jwt-secret".into(),
        },
        ServerSetup::new(&mut OsRng),
    ));
    let upload = opaque_upload(&app, &old_account.email, b"migration-fixture-password").await;
    let mut request = json!({
        "email": old_account.email,
        "upload_b64": upload,
        "enrollment_code": "incorrect-code",
        "wrapped_vault_key_json": "replacement-must-be-ignored",
    });
    let endpoint = "/api/v1/auth/register";
    assert_eq!(
        post_json(&app, endpoint, request.clone()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    request["enrollment_code"] = json!(code);
    let response = post_json(&app, endpoint, request.clone()).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(json_body(response).await["user_id"], old_account.id);
    assert_eq!(
        post_json(&app, endpoint, request).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let updated = db.get_user_by_id(&old_account.id).unwrap().unwrap();
    assert!(updated.auth_verifier_b64.starts_with("opaque-v1:"));
    assert_eq!(
        updated.wrapped_vault_key_json,
        old_account.wrapped_vault_key_json
    );
    assert_eq!(updated.totp_secret_b32, old_account.totp_secret_b32);
    assert!(updated.totp_enabled);
}

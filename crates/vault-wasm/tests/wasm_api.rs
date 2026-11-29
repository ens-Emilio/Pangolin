use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use vault_core::{
    derive_key_bundle, generate_salt, EncryptedItem, KdfParams, LoginData, VaultItem, VaultKey,
};
use vault_wasm::{wasm_compute_totp, wasm_generate_password, WasmVault};

#[test]
fn test_wasm_vault_lifecycle_and_origin_filter() {
    let salt = generate_salt();
    let params = KdfParams::test_fast();
    let bundle = derive_key_bundle(b"wasm-master-pw", &salt, params).unwrap();
    let vk = VaultKey::generate();
    let wrapped = vk.wrap(&bundle.master_encryption_key).unwrap();

    let gh = VaultItem::new_login(
        "GitHub",
        LoginData {
            username: "alice".into(),
            password: "Strong!Password#1".into(),
            urls: vec!["https://github.com/login".into()],
            totp_secret: None,
            notes: None,
        },
    );
    let gl = VaultItem::new_login(
        "GitLab",
        LoginData {
            username: "alice".into(),
            password: "Strong!Password#2".into(),
            urls: vec!["https://gitlab.com/users/sign_in".into()],
            totp_secret: None,
            notes: None,
        },
    );
    let enc_list = vec![
        EncryptedItem::encrypt(&gh, &vk).unwrap(),
        EncryptedItem::encrypt(&gl, &vk).unwrap(),
    ];

    let mut wasm_vault = WasmVault::new();
    assert!(!wasm_vault.is_unlocked());

    wasm_vault
        .unlock(
            "wasm-master-pw".into(),
            &B64.encode(salt),
            &serde_json::to_string(&wrapped).unwrap(),
            &serde_json::to_string(&params).unwrap(),
        )
        .unwrap();
    assert!(wasm_vault.is_unlocked());

    let filtered_json = wasm_vault
        .list_metadata_for_origin(&serde_json::to_string(&enc_list).unwrap(), "https://github.com")
        .unwrap();
    let filtered: Vec<vault_core::ItemMetadata> = serde_json::from_str(&filtered_json).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].title, "GitHub");

    wasm_vault.lock();
    assert!(!wasm_vault.is_unlocked());
}

#[test]
fn test_wasm_helpers() {
    let pw = wasm_generate_password(
        r#"{"length":16,"uppercase":true,"lowercase":true,"digits":true,"symbols":false,"exclude_ambiguous":true}"#,
    )
    .unwrap();
    assert_eq!(pw.len(), 16);

    let code = wasm_compute_totp("JBSWY3DPEHPK3PXP", 1_700_000_000).unwrap();
    assert_eq!(code.len(), 6);
}

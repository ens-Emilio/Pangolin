use std::io::Cursor;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use vault_core::{
    derive_key_bundle, generate_salt, EncryptedItem, KdfParams, LoginData, VaultItem, VaultKey,
};
use vault_daemon::native_messaging::{
    handle_native_request, read_native_message, write_native_message, NativeRequest,
    NativeResponse,
};
use vault_daemon::session::SessionManager;

#[test]
fn test_session_auto_lock_and_native_messaging() {
    let salt = generate_salt();
    let params = KdfParams::test_fast();
    let bundle = derive_key_bundle(b"daemon-pw", &salt, params).unwrap();
    let vk = VaultKey::generate();
    let wrapped = vk.wrap(&bundle.master_encryption_key).unwrap();

    let item = VaultItem::new_login(
        "GitHub",
        LoginData {
            username: "alice".into(),
            password: "Str0ng!Password".into(),
            urls: vec!["https://github.com/login".into()],
            totp_secret: None,
            notes: None,
        },
    );
    let enc = EncryptedItem::encrypt(&item, &vk).unwrap();

    let session = SessionManager::new(Duration::from_millis(50));
    session.load_encrypted_items(vec![enc]);
    session
        .unlock("daemon-pw".into(), &B64.encode(salt), &wrapped, params)
        .unwrap();
    assert!(session.is_unlocked());

    // Native messaging framing roundtrip
    let payload = br#"{"type":"list_for_origin","origin":"https://github.com"}"#;
    let mut framed = Vec::new();
    framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    framed.extend_from_slice(payload);

    let req = read_native_message(&mut Cursor::new(framed)).unwrap().unwrap();
    let resp = handle_native_request(&session, req);
    match resp {
        NativeResponse::Items { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].title, "GitHub");
        }
        other => panic!("unexpected response: {other:?}"),
    }

    let mut out = Vec::new();
    write_native_message(&mut out, &NativeResponse::Ok).unwrap();
    assert!(out.len() > 4);

    // Wait for inactivity auto-lock
    std::thread::sleep(Duration::from_millis(80));
    assert!(matches!(session.decrypt_item(item.id), Err(vault_core::VaultError::Locked)));
    assert!(!session.is_unlocked());
    assert!(matches!(
        handle_native_request(&session, NativeRequest::Status),
        NativeResponse::Status { unlocked: false }
    ));
}

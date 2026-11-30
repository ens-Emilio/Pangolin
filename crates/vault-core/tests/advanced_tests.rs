use chrono::{Duration, Utc};
use vault_core::advanced::{
    compute_vault_health_score, create_pangolin_send, export_csv_logins, generate_wifi_qr_payload,
    hibp_k_anonymity_parts, import_csv_logins, mix_password_with_keyfile, open_pangolin_send,
    WifiData,
};

#[test]
fn test_keyfile_mix_and_hibp_k_anonymity() {
    let m1 = mix_password_with_keyfile(b"master", b"keyfile-a");
    let m2 = mix_password_with_keyfile(b"master", b"keyfile-b");
    assert_eq!(m1.len(), 32);
    assert_ne!(m1, m2);

    let (prefix, suffix) = hibp_k_anonymity_parts("password");
    assert_eq!(prefix, "5BAA6");
    assert_eq!(suffix.len(), 35);
}

#[test]
fn test_pangolin_send_roundtrip() {
    let exp = Utc::now() + Duration::hours(1);
    let (env, key) = create_pangolin_send(b"top-secret-link", exp, 3).unwrap();
    let pt = open_pangolin_send(&env, &key).unwrap();
    assert_eq!(pt, b"top-secret-link");
    assert!(open_pangolin_send(&env, "invalid").is_err());
}

#[test]
fn test_csv_import_export_and_health_score() {
    let csv = "title,url,username,password\nGitHub,https://github.com,dev,Str0ng!Pass#2026!XYZ\nOldSite,http://old.local,user,12345\n";
    let items = import_csv_logins(csv).unwrap();
    assert_eq!(items.len(), 2);

    let exported = export_csv_logins(&items).unwrap();
    assert!(exported.contains("GitHub"));
    assert!(exported.contains("OldSite"));

    let quoted = "title,url,username,password\nSample,https://example.com,user,\"  with,comma and \"\"quote\"\"\n next line  \"\n";
    let expected = import_csv_logins(quoted).unwrap();
    let exported = export_csv_logins(&expected).unwrap();
    let actual = import_csv_logins(&exported).unwrap();
    assert_eq!(expected[0].payload, actual[0].payload);

    let health = compute_vault_health_score(&items);
    assert_eq!(health.total_items, 2);
    assert_eq!(health.http_only_count, 1);
    assert!(health.score < 100);
}

#[test]
fn test_wifi_qr_payload() {
    let qr = generate_wifi_qr_payload(&WifiData {
        ssid: "Office:5G".into(),
        password: "pass;word".into(),
        security: "WPA".into(),
    });
    assert_eq!(qr, "WIFI:T:WPA;S:Office\\:5G;P:pass\\;word;;");
}

#[test]
fn test_encrypted_attachment_and_shared_vault_envelope() {
    use vault_core::advanced::{
        decrypt_attachment, encrypt_attachment, unwrap_shared_vault_key, wrap_shared_vault_key,
    };
    use vault_core::VaultKey;

    let vk = VaultKey::generate();
    let att = encrypt_attachment(&vk, "cert.pem", "application/x-pem-file", b"-----BEGIN CERT-----").unwrap();
    let pt = decrypt_attachment(&vk, &att).unwrap();
    assert_eq!(pt, b"-----BEGIN CERT-----");

    let shared_secret = [7u8; 32];
    let team_key = [42u8; 32];
    let env = wrap_shared_vault_key("team-1", "alice", &shared_secret, &team_key).unwrap();
    let unwrapped = unwrap_shared_vault_key(&env, &shared_secret).unwrap();
    assert_eq!(unwrapped, team_key);
}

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
    let items = import_csv_logins(csv);
    assert_eq!(items.len(), 2);

    let exported = export_csv_logins(&items);
    assert!(exported.contains("GitHub"));
    assert!(exported.contains("OldSite"));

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

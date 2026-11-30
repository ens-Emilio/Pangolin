use vault_core::{
    audit_vault_items, compute_totp, derive_key_bundle, generate_passphrase, generate_password,
    generate_salt, origin_matches_url, parse_otpauth_uri, AuthKey, EncryptedItem, KdfParams,
    LoginData, PasswordOptions, PasswordStrength, SecretBytes32, TotpAlgorithm, TotpConfig,
    VaultItem, VaultKey,
};
use zeroize::Zeroize;

#[test]
fn test_key_hierarchy_and_master_password_rotation() {
    let salt1 = generate_salt();
    let params = KdfParams::test_fast();

    let bundle1 = derive_key_bundle(b"correct-horse-battery-staple", &salt1, params).unwrap();
    let vault_key = VaultKey::generate();
    let wrapped1 = vault_key.wrap(&bundle1.master_encryption_key).unwrap();

    let item = VaultItem::new_login(
        "GitHub",
        LoginData {
            username: "alice@example.com".into(),
            password: "S3cure!Password#2026".into(),
            urls: vec!["https://github.com/login".into()],
            totp_secret: None,
            notes: None,
        },
    );
    let encrypted = EncryptedItem::encrypt(&item, &vault_key).unwrap();

    let salt2 = generate_salt();
    let bundle2 = derive_key_bundle(b"new-even-stronger-passphrase", &salt2, params).unwrap();
    let wrapped2 = vault_key.wrap(&bundle2.master_encryption_key).unwrap();

    let unwrapped_vk = VaultKey::unwrap(&wrapped2, &bundle2.master_encryption_key).unwrap();
    assert_eq!(unwrapped_vk.as_bytes(), vault_key.as_bytes());
    let decrypted = encrypted.decrypt(&unwrapped_vk).unwrap();
    assert_eq!(decrypted, item);

    assert!(VaultKey::unwrap(&wrapped2, &bundle1.master_encryption_key).is_err());
    assert!(VaultKey::unwrap(&wrapped1, &bundle1.master_encryption_key).is_ok());
}

#[test]
fn test_deterministic_kdf_vector() {
    let salt = *b"pangolin-salt-16";
    let params = KdfParams::test_fast();
    let b1 = derive_key_bundle(b"master-pass", &salt, params).unwrap();
    let b2 = derive_key_bundle(b"master-pass", &salt, params).unwrap();

    assert_eq!(b1.auth_key.as_bytes(), b2.auth_key.as_bytes());
    assert_ne!(b1.auth_key.as_bytes(), &[0u8; 32]);

    let nonce = b"server-challenge-nonce-32-bytes!";
    let sig = b1.auth_key.sign_challenge(nonce).unwrap();
    assert!(AuthKey::verify_challenge(b2.auth_key.as_bytes(), nonce, &sig).unwrap());
    assert!(!AuthKey::verify_challenge(b2.auth_key.as_bytes(), b"wrong-nonce", &sig).unwrap());
}

#[test]
fn test_aad_tamper_detection() {
    let vk = VaultKey::generate();
    let item = VaultItem::new_login(
        "Bank",
        LoginData {
            username: "user".into(),
            password: "Str0ng!Password#1".into(),
            urls: vec!["https://bank.example".into()],
            totp_secret: None,
            notes: None,
        },
    );
    let mut encrypted = EncryptedItem::encrypt(&item, &vk).unwrap();
    encrypted.revision = 999;
    assert!(encrypted.decrypt(&vk).is_err());
}

#[test]
fn test_rfc6238_totp_vectors() {
    let cfg_sha1 = TotpConfig {
        secret_base32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        digits: 8,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    };
    assert_eq!(compute_totp(&cfg_sha1, 59).unwrap(), "94287082");
    assert_eq!(compute_totp(&cfg_sha1, 1111111109).unwrap(), "07081804");

    let parsed = parse_otpauth_uri(
        "otpauth://totp/Pangolin:alice@example.com?secret=JBSWY3DPEHPK3PXP&digits=6&period=30&algorithm=SHA1",
    )
    .unwrap();
    assert_eq!(parsed.digits, 6);
    assert_eq!(parsed.period, 30);
    assert_eq!(compute_totp(&parsed, 1_700_000_000).unwrap().len(), 6);
    let empty = TotpConfig { secret_base32: " - = ".into(), ..parsed };
    assert!(compute_totp(&empty, 59).is_err());
}

#[test]
fn test_password_and_passphrase_generators() {
    let opts = PasswordOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
    };
    let pw = generate_password(&opts).unwrap();
    assert_eq!(pw.len(), 24);
    assert!(!pw.chars().any(|c| "0O1lI".contains(c)));

    let phrase = generate_passphrase(5, "-").unwrap();
    assert_eq!(phrase.split('-').count(), 5);
}

#[test]
fn test_strict_origin_matching() {
    assert!(origin_matches_url("https://github.com", "https://github.com/login"));
    assert!(origin_matches_url("https://github.com:443", "https://github.com/settings"));
    assert!(!origin_matches_url("https://evil.github.com", "https://github.com/login"));
    assert!(!origin_matches_url("http://github.com", "https://github.com/login"));
    assert!(!origin_matches_url("https://github.com:8443", "https://github.com/login"));
    assert!(!origin_matches_url("javascript:alert(1)", "https://github.com/login"));
}

#[test]
fn test_zeroize_clears_secret_buffer() {
    let mut secret = SecretBytes32::new([0xAA; 32]);
    assert_eq!(secret.as_bytes(), &[0xAA; 32]);
    secret.zeroize();
    assert_eq!(secret.as_bytes(), &[0u8; 32]);
}

#[test]
fn test_vault_audit_weak_and_reused() {
    let item1 = VaultItem::new_login(
        "Site A",
        LoginData {
            username: "a".into(),
            password: "123456".into(),
            urls: vec![],
            totp_secret: None,
            notes: None,
        },
    );
    let item2 = VaultItem::new_login(
        "Site B",
        LoginData {
            username: "b".into(),
            password: "123456".into(),
            urls: vec![],
            totp_secret: None,
            notes: None,
        },
    );
    let report = audit_vault_items(&[item1, item2]);
    assert_eq!(report.total_logins, 2);
    assert_eq!(report.weak_count, 2);
    assert_eq!(report.reused_count, 2);
    assert_eq!(report.findings[0].strength, PasswordStrength::VeryWeak);
}

#[test]
fn test_recovery_key_wrap_unwrap_and_format() {
    use vault_core::{RecoveryKey, VaultKey};

    let vk = VaultKey::generate();
    let rk = RecoveryKey::generate();
    let formatted = rk.to_formatted();
    assert!(formatted.contains('-'));

    let parsed = RecoveryKey::from_formatted(&formatted.to_lowercase()).expect("parse recovery key");
    let wrapped = vk.wrap_with_recovery_key(&rk).expect("wrap with recovery key");
    let recovered = VaultKey::unwrap_with_recovery_key(&wrapped, &parsed).expect("unwrap");
    assert_eq!(vk.as_bytes(), recovered.as_bytes());

    let wrong = RecoveryKey::generate();
    assert!(VaultKey::unwrap_with_recovery_key(&wrapped, &wrong).is_err());
}

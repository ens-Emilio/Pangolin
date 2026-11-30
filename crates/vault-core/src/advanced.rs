use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::audit::audit_vault_items;
use crate::crypto::{aead_decrypt, aead_encrypt, SecretBytes32};
use crate::error::{Result, VaultError};
use crate::models::{LoginData, VaultItem, VaultItemPayload};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKind {
    Text,
    Hidden,
    Boolean,
    Date,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    #[zeroize(skip)]
    pub kind: CustomFieldKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub password: String,
    #[zeroize(skip)]
    pub changed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IdentityData {
    pub full_name: String,
    pub document_number: String,
    pub passport_number: Option<String>,
    pub address: Option<String>,
    pub phone: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SshKeyData {
    pub public_key: String,
    pub private_key: String,
    pub passphrase: Option<String>,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GpgKeyData {
    pub key_id: String,
    pub public_key_armored: String,
    pub private_key_armored: String,
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ApiSecretData {
    pub provider: String,
    pub env_var_name: String,
    pub secret_value: String,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SoftwareLicenseData {
    pub product: String,
    pub license_key: String,
    pub licensed_to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DatabaseData {
    pub engine: String,
    pub host: String,
    pub port: u16,
    pub database_name: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct WifiData {
    pub ssid: String,
    pub password: String,
    pub security: String, // WPA, WEP, nopass
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityPolicy {
    pub min_password_length: usize,
    pub max_failed_attempts: u32,
    pub auto_destruct_on_max_failures: bool,
    pub auto_lock_minutes: u32,
    pub require_2fa: bool,
    pub rotation_reminder_days: u32,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            min_password_length: 12,
            max_failed_attempts: 5,
            auto_destruct_on_max_failures: false,
            auto_lock_minutes: 5,
            require_2fa: false,
            rotation_reminder_days: 90,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub detail: String,
}

/// Mixes a local keyfile with the master password using SHA-256 domain separation.
pub fn mix_password_with_keyfile(master_password: &[u8], keyfile_bytes: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"pangolin-keyfile-mix-v1:");
    hasher.update((master_password.len() as u64).to_be_bytes());
    hasher.update(master_password);
    hasher.update((keyfile_bytes.len() as u64).to_be_bytes());
    hasher.update(keyfile_bytes);
    hasher.finalize().to_vec()
}

/// Returns (5-char uppercase SHA-1 prefix, 35-char uppercase SHA-1 suffix) for k-anonymity HIBP checks.
pub fn hibp_k_anonymity_parts(password: &str) -> (String, String) {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let hex = hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<String>();
    (hex[..5].to_string(), hex[5..].to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHealthScore {
    pub score: u8,
    pub total_items: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub http_only_count: usize,
    pub missing_totp_count: usize,
}

pub fn compute_vault_health_score(items: &[VaultItem]) -> VaultHealthScore {
    let report = audit_vault_items(items);
    let mut http_only_count = 0usize;
    let mut missing_totp_count = 0usize;

    for item in items {
        if item.deleted {
            continue;
        }
        if let VaultItemPayload::Login(login) = &item.payload {
            if login.urls.iter().any(|u| u.starts_with("http://")) {
                http_only_count += 1;
            }
            if login.totp_secret.as_deref().unwrap_or("").is_empty() {
                missing_totp_count += 1;
            }
        }
    }

    let total = report.total_logins;
    if total == 0 {
        return VaultHealthScore {
            score: 100,
            total_items: 0,
            weak_count: 0,
            reused_count: 0,
            http_only_count: 0,
            missing_totp_count: 0,
        };
    }

    let penalty = (report.weak_count * 15)
        + (report.reused_count * 12)
        + (http_only_count * 8)
        + (missing_totp_count * 3);
    let score = 100usize.saturating_sub(penalty).min(100) as u8;

    VaultHealthScore {
        score,
        total_items: total,
        weak_count: report.weak_count,
        reused_count: report.reused_count,
        http_only_count,
        missing_totp_count,
    }
}

/// Generates a standard Wi-Fi QR code payload string.
pub fn generate_wifi_qr_payload(wifi: &WifiData) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace(';', "\\;").replace(':', "\\:");
    format!(
        "WIFI:T:{};S:{};P:{};;",
        wifi.security,
        esc(&wifi.ssid),
        esc(&wifi.password)
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PangolinSendEnvelope {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub expires_at: DateTime<Utc>,
    pub max_views: u32,
}

const SEND_AAD: &[u8] = b"pangolin:send:v1";

/// Encrypts a secret payload for ephemeral link sharing; returns (envelope, fragment_key_b64).
pub fn create_pangolin_send(
    plaintext: &[u8],
    expires_at: DateTime<Utc>,
    max_views: u32,
) -> Result<(PangolinSendEnvelope, String)> {
    let key = SecretBytes32::random();
    let (nonce, ciphertext) = aead_encrypt(key.as_bytes(), plaintext, SEND_AAD)?;
    let fragment_key_b64 = B64.encode(key.as_bytes());
    Ok((
        PangolinSendEnvelope {
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
            expires_at,
            max_views,
        },
        fragment_key_b64,
    ))
}

/// Decrypts a Pangolin Send envelope using the URL fragment key.
pub fn open_pangolin_send(
    envelope: &PangolinSendEnvelope,
    fragment_key_b64: &str,
) -> Result<Vec<u8>> {
    let key_vec = B64
        .decode(fragment_key_b64)
        .map_err(|_| VaultError::Decryption)?;
    if key_vec.len() != 32 {
        return Err(VaultError::InvalidLength);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_vec);

    let nonce_vec = B64
        .decode(&envelope.nonce_b64)
        .map_err(|_| VaultError::Decryption)?;
    if nonce_vec.len() != 24 {
        return Err(VaultError::InvalidLength);
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);

    let ct = B64
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| VaultError::Decryption)?;
    aead_decrypt(&key, &nonce, &ct, SEND_AAD)
}

/// Imports login records from Pangolin, Chromium, Firefox, or Bitwarden CSV.
pub fn import_csv_logins(csv_content: &str) -> Result<Vec<VaultItem>> {
    let invalid_csv = |err: csv::Error| VaultError::Encoding(err.to_string());
    let mut reader = csv::Reader::from_reader(csv_content.as_bytes());
    let headers = reader.headers().map_err(invalid_csv)?;
    let column = |aliases: &[&str]| {
        headers.iter().position(|header| {
            aliases.iter().any(|alias| header.trim().eq_ignore_ascii_case(alias))
        })
    };
    let required = |aliases: &[&str]| {
        column(aliases).ok_or_else(|| VaultError::Encoding(format!("missing CSV column {}", aliases[0])))
    };
    let title = column(&["title", "name"]);
    let url = required(&["url", "login_uri"])?;
    let username = required(&["username", "login_username"])?;
    let password = required(&["password", "login_password"])?;
    let kind = column(&["type"]);
    let notes = column(&["notes"]);
    let totp = column(&["login_totp", "totp"]);
    let mut items = Vec::new();

    for (index, row) in reader.records().enumerate() {
        let row = row.map_err(invalid_csv)?;
        let field = |column| row.get(column).unwrap_or_default();
        if kind.is_some_and(|column| field(column) != "login") {
            continue;
        }
        let optional_field = |column: Option<usize>| {
            column.map(field).filter(|value| !value.is_empty()).map(str::to_owned)
        };
        let domain = field(url);
        let title = optional_field(title)
            .or_else(|| (!domain.is_empty()).then(|| domain.to_owned()))
            .unwrap_or_else(|| format!("Imported login {}", index + 1));
        items.push(VaultItem::new_login(title, LoginData {
            username: field(username).to_owned(),
            password: field(password).to_owned(),
            urls: (!domain.is_empty()).then(|| domain.to_owned()).into_iter().collect(),
            totp_secret: optional_field(totp),
            notes: optional_field(notes),
        }));
    }
    Ok(items)
}

/// Exports the login fields supported by the Pangolin CSV format.
pub fn export_csv_logins(items: &[VaultItem]) -> Result<String> {
    let invalid_csv = |err: csv::Error| VaultError::Encoding(err.to_string());
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(["title", "url", "username", "password"]).map_err(invalid_csv)?;
    for item in items.iter().filter(|item| !item.deleted) {
        if let VaultItemPayload::Login(login) = &item.payload {
            writer.write_record([
                item.title.as_str(),
                login.urls.first().map_or("", String::as_str),
                &login.username,
                &login.password,
            ]).map_err(invalid_csv)?;
        }
    }
    let bytes = writer.into_inner().map_err(|err| VaultError::Encoding(err.to_string()))?;
    String::from_utf8(bytes).map_err(|err| VaultError::Encoding(err.to_string()))
}

// Feature #25: Encrypted binary attachments (PDF, .pem, images) sealed with XChaCha20-Poly1305
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedAttachment {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

const ATTACHMENT_AAD: &[u8] = b"pangolin:attachment:v1";

pub fn encrypt_attachment(
    vault_key: &crate::crypto::VaultKey,
    filename: &str,
    mime_type: &str,
    raw_bytes: &[u8],
) -> Result<EncryptedAttachment> {
    let (nonce, ct) = aead_encrypt(vault_key.as_bytes(), raw_bytes, ATTACHMENT_AAD)?;
    Ok(EncryptedAttachment {
        filename: filename.to_string(),
        mime_type: mime_type.to_string(),
        size_bytes: raw_bytes.len(),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
    })
}

pub fn decrypt_attachment(
    vault_key: &crate::crypto::VaultKey,
    att: &EncryptedAttachment,
) -> Result<Vec<u8>> {
    let nonce_vec = B64.decode(&att.nonce_b64).map_err(|_| VaultError::Decryption)?;
    if nonce_vec.len() != 24 {
        return Err(VaultError::InvalidLength);
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    let ct = B64.decode(&att.ciphertext_b64).map_err(|_| VaultError::Decryption)?;
    aead_decrypt(vault_key.as_bytes(), &nonce, &ct, ATTACHMENT_AAD)
}

// Feature #86: E2E Shared Vault Key Envelope for team members
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedVaultEnvelope {
    pub team_id: String,
    pub recipient_id: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
}

const SHARED_VAULT_AAD: &[u8] = b"pangolin:shared-vault:v1";

pub fn wrap_shared_vault_key(
    team_id: &str,
    recipient_id: &str,
    shared_secret_32: &[u8; 32],
    team_vault_key: &[u8; 32],
) -> Result<SharedVaultEnvelope> {
    let (nonce, ct) = aead_encrypt(shared_secret_32, team_vault_key, SHARED_VAULT_AAD)?;
    Ok(SharedVaultEnvelope {
        team_id: team_id.to_string(),
        recipient_id: recipient_id.to_string(),
        nonce_b64: B64.encode(nonce),
        wrapped_key_b64: B64.encode(ct),
    })
}

pub fn unwrap_shared_vault_key(
    envelope: &SharedVaultEnvelope,
    shared_secret_32: &[u8; 32],
) -> Result<[u8; 32]> {
    let nonce_vec = B64.decode(&envelope.nonce_b64).map_err(|_| VaultError::Decryption)?;
    if nonce_vec.len() != 24 {
        return Err(VaultError::InvalidLength);
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    let ct = B64.decode(&envelope.wrapped_key_b64).map_err(|_| VaultError::Decryption)?;
    let mut pt = aead_decrypt(shared_secret_32, &nonce, &ct, SHARED_VAULT_AAD)?;
    if pt.len() != 32 {
        pt.zeroize();
        return Err(VaultError::InvalidLength);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&pt);
    pt.zeroize();
    Ok(out)
}

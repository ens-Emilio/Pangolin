use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{aead_decrypt, aead_encrypt, KdfParams, VaultKey, WrappedVaultKey};
use crate::error::{Result, VaultError};

pub const ITEM_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VaultItemKind {
    Login,
    SecureNote,
    Card,
    TotpSeed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LoginData {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub totp_secret: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecureNoteData {
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CardData {
    pub cardholder_name: String,
    pub number: String,
    pub exp_month: u8,
    pub exp_year: u16,
    pub cvv: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TotpSeedData {
    pub issuer: String,
    pub account_name: String,
    pub secret_base32: String,
    pub digits: u32,
    pub period: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum VaultItemPayload {
    Login(LoginData),
    SecureNote(SecureNoteData),
    Card(CardData),
    TotpSeed(TotpSeedData),
}

impl Zeroize for VaultItemPayload {
    fn zeroize(&mut self) {
        match self {
            VaultItemPayload::Login(d) => d.zeroize(),
            VaultItemPayload::SecureNote(d) => d.zeroize(),
            VaultItemPayload::Card(d) => d.zeroize(),
            VaultItemPayload::TotpSeed(d) => d.zeroize(),
        }
    }
}

impl Drop for VaultItemPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub pw: String,
    pub at: String,
}

impl std::fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHistoryEntry").field("at", &self.at).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultItem {
    pub id: Uuid,
    pub title: String,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub payload: VaultItemPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<PasswordHistoryEntry>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub revision: u64,
    pub deleted: bool,
}

impl VaultItem {
    pub fn new_login(title: impl Into<String>, login: LoginData) -> Self {
        Self::new(title, VaultItemPayload::Login(login))
    }

    pub fn new_secure_note(title: impl Into<String>, note: SecureNoteData) -> Self {
        Self::new(title, VaultItemPayload::SecureNote(note))
    }

    fn new(title: impl Into<String>, payload: VaultItemPayload) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            title: title.into(),
            folder: None,
            tags: Vec::new(),
            favorite: false,
            payload,
            custom_fields: None,
            password_history: Vec::new(),
            created_at: now,
            updated_at: now,
            revision: 1,
            deleted: false,
        }
    }

    pub fn kind(&self) -> VaultItemKind {
        match self.payload {
            VaultItemPayload::Login(_) => VaultItemKind::Login,
            VaultItemPayload::SecureNote(_) => VaultItemKind::SecureNote,
            VaultItemPayload::Card(_) => VaultItemKind::Card,
            VaultItemPayload::TotpSeed(_) => VaultItemKind::TotpSeed,
        }
    }

    pub fn urls(&self) -> &[String] {
        match &self.payload {
            VaultItemPayload::Login(l) => &l.urls,
            _ => &[],
        }
    }

    pub fn metadata(&self) -> ItemMetadata {
        ItemMetadata {
            id: self.id,
            kind: self.kind(),
            has_totp: matches!(&self.payload, VaultItemPayload::Login(login) if login.totp_secret.is_some()),
            title: self.title.clone(),
            folder: self.folder.clone(),
            tags: self.tags.clone(),
            favorite: self.favorite,
            urls: self.urls().to_vec(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            revision: self.revision,
            deleted: self.deleted,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemMetadata {
    pub id: Uuid,
    pub kind: VaultItemKind,
    #[serde(default)]
    pub has_totp: bool,
    pub title: String,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub urls: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub revision: u64,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedItem {
    pub id: Uuid,
    pub schema_version: u16,
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    pub deleted: bool,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl EncryptedItem {
    pub fn aad_bytes(id: Uuid, schema_version: u16, revision: u64, updated_at: DateTime<Utc>) -> Vec<u8> {
        format!(
            "pangolin:item:v{}:{}:{}:{}",
            schema_version,
            id,
            revision,
            updated_at.timestamp_millis()
        )
        .into_bytes()
    }

    pub fn encrypt(item: &VaultItem, vault_key: &VaultKey) -> Result<Self> {
        let mut plaintext = serde_json::to_vec(item)?;
        let aad = Self::aad_bytes(item.id, ITEM_SCHEMA_VERSION, item.revision, item.updated_at);
        let res = aead_encrypt(vault_key.as_bytes(), &plaintext, &aad);
        plaintext.zeroize();
        let (nonce, ciphertext) = res?;

        Ok(Self {
            id: item.id,
            schema_version: ITEM_SCHEMA_VERSION,
            revision: item.revision,
            updated_at: item.updated_at,
            deleted: item.deleted,
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
        })
    }

    pub fn decrypt(&self, vault_key: &VaultKey) -> Result<VaultItem> {
        if self.schema_version != ITEM_SCHEMA_VERSION {
            return Err(VaultError::Decryption);
        }
        let nonce_vec = B64
            .decode(&self.nonce_b64)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        let ciphertext = B64
            .decode(&self.ciphertext_b64)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        let nonce: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| VaultError::InvalidLength)?;

        let aad = Self::aad_bytes(self.id, self.schema_version, self.revision, self.updated_at);
        let mut plaintext = aead_decrypt(vault_key.as_bytes(), &nonce, &ciphertext, &aad)?;
        let item_res = serde_json::from_slice::<VaultItem>(&plaintext);
        plaintext.zeroize();
        Ok(item_res?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultExportBundle {
    pub format_version: u16,
    pub exported_at: DateTime<Utc>,
    pub salt_b64: String,
    pub kdf_params: KdfParams,
    pub wrapped_vault_key: WrappedVaultKey,
    pub items: Vec<EncryptedItem>,
}

pub fn origin_matches_url(target_origin: &str, stored_url: &str) -> bool {
    let Ok(target) = Url::parse(target_origin) else {
        return false;
    };
    let Ok(stored) = Url::parse(stored_url) else {
        return false;
    };
    if !matches!(target.scheme(), "https" | "http") {
        return false;
    }
    target.scheme() == stored.scheme()
        && target.host_str().is_some()
        && target.host_str() == stored.host_str()
        && target.port_or_known_default() == stored.port_or_known_default()
}

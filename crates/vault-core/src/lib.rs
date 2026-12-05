pub mod advanced;
pub mod alias;
pub mod auth;
pub mod audit;
pub mod crypto;
pub mod crypto_v2;
pub mod error;
pub mod generator;
pub mod importers;
pub mod kdbx;
pub mod models;
pub mod passkeys;
pub mod sync_providers;
pub mod totp;

pub use audit::{audit_vault_items, evaluate_password_strength, AuditFinding, AuditReport, PasswordStrength};
pub use crypto::{
    aead_decrypt, aead_encrypt, derive_key_bundle, derive_master_key, expand_master_key,
    generate_salt, AuthKey, DerivedKeyBundle, KdfParams, MasterEncryptionKey, MasterKey,
    RecoveryKey, SecretBytes32, VaultKey, WrappedVaultKey,
};
pub use error::{Result, VaultError};
pub use generator::{generate_passphrase, generate_password, PasswordOptions};
pub use models::{
    origin_matches_url, CardData, EncryptedItem, ItemMetadata, LoginData, SecureNoteData,
    TotpSeedData, VaultExportBundle, VaultItem, VaultItemKind, VaultItemPayload,
};
pub use totp::{compute_totp, parse_otpauth_uri, TotpAlgorithm, TotpConfig};

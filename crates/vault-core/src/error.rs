use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("encryption failed")]
    Encryption,

    #[error("decryption failed or authentication tag invalid")]
    Decryption,

    #[error("invalid key or buffer length")]
    InvalidLength,

    #[error("invalid base64 or encoding: {0}")]
    Encoding(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("invalid TOTP configuration: {0}")]
    Totp(String),

    #[error("invalid generator options: {0}")]
    Generator(String),

    #[error("vault is locked")]
    Locked,
}

pub type Result<T> = std::result::Result<T, VaultError>;

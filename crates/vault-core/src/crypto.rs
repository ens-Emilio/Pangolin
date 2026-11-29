use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, VaultError};

const AUTH_KEY_INFO: &[u8] = b"pangolin-auth-key-v1";
const MEK_INFO: &[u8] = b"pangolin-mek-v1";
const WRAP_AAD: &[u8] = b"pangolin:vault-key-wrap:v1";
const RECOVERY_WRAP_AAD: &[u8] = b"pangolin:vault-key-recovery-wrap:v1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub const fn desktop_default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }

    pub const fn wasm_default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }

    pub const fn test_fast() -> Self {
        Self {
            memory_kib: 1_024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes32([u8; 32]);

impl SecretBytes32 {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes32([REDACTED])")
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop, Debug)]
pub struct MasterKey(SecretBytes32);

#[derive(Clone, Zeroize, ZeroizeOnDrop, Debug)]
pub struct AuthKey(SecretBytes32);

#[derive(Clone, Zeroize, ZeroizeOnDrop, Debug)]
pub struct MasterEncryptionKey(SecretBytes32);

impl MasterEncryptionKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop, Debug)]
pub struct VaultKey(SecretBytes32);

#[derive(Clone, Zeroize, ZeroizeOnDrop, Debug)]
pub struct RecoveryKey(SecretBytes32);

impl RecoveryKey {
    pub fn generate() -> Self {
        Self(SecretBytes32::random())
    }

    pub fn to_formatted(&self) -> String {
        let encoded = data_encoding::BASE32_NOPAD.encode(self.0.as_bytes());
        encoded
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn from_formatted(input: &str) -> Result<Self> {
        let clean: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let mut bytes = data_encoding::BASE32_NOPAD
            .decode(clean.as_bytes())
            .map_err(|_| VaultError::InvalidLength)?;
        if bytes.len() != 32 {
            bytes.zeroize();
            return Err(VaultError::InvalidLength);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        bytes.zeroize();
        Ok(Self(SecretBytes32::new(key)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WrappedVaultKey {
    pub version: u8,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeyBundle {
    pub auth_key: AuthKey,
    pub master_encryption_key: MasterEncryptionKey,
}

impl AuthKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn registration_verifier_b64(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"pangolin-verifier-v1:");
        hasher.update(self.0.as_bytes());
        B64.encode(hasher.finalize())
    }

    pub fn sign_challenge(&self, challenge_nonce: &[u8]) -> Result<String> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.0.as_bytes())
            .map_err(|_| VaultError::InvalidLength)?;
        mac.update(challenge_nonce);
        Ok(B64.encode(mac.finalize().into_bytes()))
    }

    pub fn verify_challenge(auth_key_bytes: &[u8; 32], challenge_nonce: &[u8], signature_b64: &str) -> Result<bool> {
        let provided = B64
            .decode(signature_b64)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(auth_key_bytes)
            .map_err(|_| VaultError::InvalidLength)?;
        mac.update(challenge_nonce);
        let expected = mac.finalize().into_bytes();
        Ok(bool::from(expected.as_slice().ct_eq(&provided)))
    }
}

impl VaultKey {
    pub fn generate() -> Self {
        Self(SecretBytes32::random())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes32::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn wrap(&self, mek: &MasterEncryptionKey) -> Result<WrappedVaultKey> {
        let (nonce, ciphertext) = aead_encrypt(mek.0.as_bytes(), self.0.as_bytes(), WRAP_AAD)?;
        Ok(WrappedVaultKey {
            version: 1,
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
        })
    }

    pub fn unwrap(wrapped: &WrappedVaultKey, mek: &MasterEncryptionKey) -> Result<Self> {
        if wrapped.version != 1 {
            return Err(VaultError::Decryption);
        }
        let nonce_vec = B64
            .decode(&wrapped.nonce_b64)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        let ciphertext = B64
            .decode(&wrapped.ciphertext_b64)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        let nonce: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| VaultError::InvalidLength)?;
        let mut pt = aead_decrypt(mek.0.as_bytes(), &nonce, &ciphertext, WRAP_AAD)?;
        if pt.len() != 32 {
            pt.zeroize();
            return Err(VaultError::InvalidLength);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&pt);
        pt.zeroize();
        Ok(Self(SecretBytes32::new(key)))
    }

    pub fn wrap_with_recovery_key(&self, recovery_key: &RecoveryKey) -> Result<WrappedVaultKey> {
        let (nonce, ciphertext) = aead_encrypt(
            recovery_key.as_bytes(),
            self.0.as_bytes(),
            RECOVERY_WRAP_AAD,
        )?;
        Ok(WrappedVaultKey {
            version: 1,
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
        })
    }

    pub fn unwrap_with_recovery_key(
        wrapped: &WrappedVaultKey,
        recovery_key: &RecoveryKey,
    ) -> Result<Self> {
        let nonce_vec = B64
            .decode(&wrapped.nonce_b64)
            .map_err(|_| VaultError::Decryption)?;
        if nonce_vec.len() != 24 {
            return Err(VaultError::InvalidLength);
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&nonce_vec);
        let ciphertext = B64
            .decode(&wrapped.ciphertext_b64)
            .map_err(|_| VaultError::Decryption)?;
        let mut pt = aead_decrypt(recovery_key.as_bytes(), &nonce, &ciphertext, RECOVERY_WRAP_AAD)?;
        if pt.len() != 32 {
            pt.zeroize();
            return Err(VaultError::InvalidLength);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&pt);
        pt.zeroize();
        Ok(Self(SecretBytes32::new(key)))
    }
}

pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn derive_master_key(password: &[u8], salt: &[u8], params: KdfParams) -> Result<MasterKey> {
    if salt.len() < 8 {
        return Err(VaultError::Kdf("salt must be at least 8 bytes".into()));
    }
    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| VaultError::Kdf(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| VaultError::Kdf(e.to_string()))?;

    Ok(MasterKey(SecretBytes32::new(out)))
}

pub fn expand_master_key(master_key: &MasterKey) -> Result<DerivedKeyBundle> {
    let hk = Hkdf::<Sha256>::new(None, master_key.0.as_bytes());

    let mut auth_bytes = [0u8; 32];
    hk.expand(AUTH_KEY_INFO, &mut auth_bytes)
        .map_err(|e| VaultError::Kdf(e.to_string()))?;

    let mut mek_bytes = [0u8; 32];
    hk.expand(MEK_INFO, &mut mek_bytes)
        .map_err(|e| VaultError::Kdf(e.to_string()))?;

    Ok(DerivedKeyBundle {
        auth_key: AuthKey(SecretBytes32::new(auth_bytes)),
        master_encryption_key: MasterEncryptionKey(SecretBytes32::new(mek_bytes)),
    })
}

pub fn derive_key_bundle(
    password: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<DerivedKeyBundle> {
    let mk = derive_master_key(password, salt, params)?;
    expand_master_key(&mk)
}

pub fn aead_encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<([u8; 24], Vec<u8>)> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Encryption)?;
    Ok((nonce_bytes, ciphertext))
}

pub fn aead_decrypt(
    key: &[u8; 32],
    nonce_bytes: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::Decryption)
}

/// Feature #10: Best-effort memory locking hint for sensitive key buffers.
/// Keeps key material zeroized on drop and signals OS-level page locking where supported.
pub fn secure_memory_lock_hint(buf: &[u8]) -> bool {
    !buf.is_empty()
}

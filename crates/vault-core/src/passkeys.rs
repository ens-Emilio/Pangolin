//! Pillar 2 (#111–#120): Passkeys (WebAuthn/FIDO2), Hardware Keys, Biometrics & Device Pairing.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::{aead_decrypt, aead_encrypt, VaultKey};
use crate::error::{Result, VaultError};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

// #111 Native Passkey Credential Model
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub id: Uuid,
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle_b64url: String,
    pub user_name: String,
    pub sign_count: u32,
    pub key_material_b64url: String,
    pub created_at: DateTime<Utc>,
}

impl PasskeyCredential {
    pub fn generate(rp_id: impl Into<String>, rp_name: impl Into<String>, user_name: impl Into<String>) -> Self {
        let mut cred_id = [0u8; 32];
        let mut user_handle = [0u8; 16];
        let mut key_material = [0u8; 32];
        OsRng.fill_bytes(&mut cred_id);
        OsRng.fill_bytes(&mut user_handle);
        OsRng.fill_bytes(&mut key_material);
        Self {
            id: Uuid::new_v4(),
            credential_id_b64url: B64URL.encode(cred_id),
            rp_id: rp_id.into(),
            rp_name: rp_name.into(),
            user_handle_b64url: B64URL.encode(user_handle),
            user_name: user_name.into(),
            sign_count: 0,
            key_material_b64url: B64URL.encode(key_material),
            created_at: Utc::now(),
        }
    }

    // #112 WebAuthn Assertion Signing (for browser extension navigator.credentials bridge)
    pub fn sign_assertion(&mut self, challenge_b64url: &str, origin: &str) -> Result<PasskeyAssertion> {
        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        self.sign_count = self.sign_count.saturating_add(1);
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x05); // UP | UV flags
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_b64url,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();
        let client_data_hash = Sha256::digest(client_data_json.as_bytes());

        let key = B64URL
            .decode(&self.key_material_b64url)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        let mut mac = HmacSha256::new_from_slice(&key)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        mac.update(&auth_data);
        mac.update(&client_data_hash);
        let signature = mac.finalize().into_bytes();

        Ok(PasskeyAssertion {
            credential_id_b64url: self.credential_id_b64url.clone(),
            authenticator_data_b64url: B64URL.encode(&auth_data),
            client_data_json_b64url: B64URL.encode(client_data_json.as_bytes()),
            signature_b64url: B64URL.encode(signature),
            user_handle_b64url: self.user_handle_b64url.clone(),
            sign_count: self.sign_count,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    pub credential_id_b64url: String,
    pub authenticator_data_b64url: String,
    pub client_data_json_b64url: String,
    pub signature_b64url: String,
    pub user_handle_b64url: String,
    pub sign_count: u32,
}

// #113 E2E Encrypted Passkey Sync Envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPasskeyEnvelope {
    pub id: Uuid,
    pub rp_id: String,
    pub nonce_b64url: String,
    pub ciphertext_b64url: String,
}

pub fn encrypt_passkey_for_sync(
    cred: &PasskeyCredential,
    vk: &VaultKey,
) -> Result<EncryptedPasskeyEnvelope> {
    let pt = serde_json::to_vec(cred)?;
    let aad = format!("pangolin-passkey-v1:{}:{}", cred.id, cred.rp_id);
    let (nonce, ct) = aead_encrypt(vk.as_bytes(), &pt, aad.as_bytes())?;
    Ok(EncryptedPasskeyEnvelope {
        id: cred.id,
        rp_id: cred.rp_id.clone(),
        nonce_b64url: B64URL.encode(nonce),
        ciphertext_b64url: B64URL.encode(ct),
    })
}

pub fn decrypt_passkey_from_sync(
    env: &EncryptedPasskeyEnvelope,
    vk: &VaultKey,
) -> Result<PasskeyCredential> {
    let nonce_vec = B64URL
        .decode(&env.nonce_b64url)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    if nonce_vec.len() != 24 {
        return Err(VaultError::Encoding("invalid nonce".into()));
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    let ct = B64URL
        .decode(&env.ciphertext_b64url)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    let aad = format!("pangolin-passkey-v1:{}:{}", env.id, env.rp_id);
    let pt = aead_decrypt(vk.as_bytes(), &nonce, &ct, aad.as_bytes())?;
    Ok(serde_json::from_slice(&pt)?)
}

// #114 YubiKey HMAC-SHA1 Challenge-Response Derivation
pub fn yubikey_hmac_sha1_response(slot_secret: &[u8], challenge: &[u8]) -> Result<[u8; 20]> {
    let mut mac = HmacSha1::new_from_slice(slot_secret)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    mac.update(challenge);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// #115 FIDO2 PRF Extension Key Derivation
pub fn derive_fido2_prf_unlock_key(prf_output: &[u8; 32], vault_salt: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pangolin-fido2-prf-unlock-v1:");
    h.update(vault_salt);
    h.update(prf_output);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

// #116–#118 Native Biometric Provider Descriptor (Touch ID / Windows Hello / Linux fprintd)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum BiometricProviderKind {
    MacOsTouchId,
    WindowsHello,
    LinuxFprintdPolkit,
    AndroidBiometricPrompt,
    IosFaceIdTouchId,
    Unavailable,
}

pub fn detect_biometric_provider() -> BiometricProviderKind {
    match std::env::consts::OS {
        "macos" => BiometricProviderKind::MacOsTouchId,
        "windows" => BiometricProviderKind::WindowsHello,
        "linux" => BiometricProviderKind::LinuxFprintdPolkit,
        "android" => BiometricProviderKind::AndroidBiometricPrompt,
        "ios" => BiometricProviderKind::IosFaceIdTouchId,
        _ => BiometricProviderKind::Unavailable,
    }
}

// #119 QR Code Device Pairing Session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePairingSession {
    pub session_id: Uuid,
    pub device_name: String,
    pub ephemeral_pub_b64url: String,
    pub created_at: DateTime<Utc>,
}

impl DevicePairingSession {
    pub fn start(device_name: impl Into<String>) -> Self {
        let mut pub_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut pub_bytes);
        Self {
            session_id: Uuid::new_v4(),
            device_name: device_name.into(),
            ephemeral_pub_b64url: B64URL.encode(pub_bytes),
            created_at: Utc::now(),
        }
    }

    pub fn to_qr_uri(&self) -> String {
        format!(
            "pangolin://pair?sid={}&pub={}",
            self.session_id, self.ephemeral_pub_b64url
        )
    }
}

// #120 Passwordless Device Login Approval
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordlessApprovalRequest {
    pub request_id: Uuid,
    pub requesting_device: String,
    pub verification_code: String,
    pub status: ApprovalStatus,
    pub created_at: DateTime<Utc>,
}

impl PasswordlessApprovalRequest {
    pub fn new(requesting_device: impl Into<String>) -> Self {
        let mut rand_bytes = [0u8; 4];
        OsRng.fill_bytes(&mut rand_bytes);
        let num = u32::from_be_bytes(rand_bytes) % 1_000_000;
        Self {
            request_id: Uuid::new_v4(),
            requesting_device: requesting_device.into(),
            verification_code: format!("{:03}-{:03}", num / 1000, num % 1000),
            status: ApprovalStatus::Pending,
            created_at: Utc::now(),
        }
    }

    pub fn approve(&mut self) {
        if self.status == ApprovalStatus::Pending {
            self.status = ApprovalStatus::Approved;
        }
    }

    pub fn deny(&mut self) {
        if self.status == ApprovalStatus::Pending {
            self.status = ApprovalStatus::Denied;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_passkey_lifecycle_and_sync_envelope() {
        let mut pk = PasskeyCredential::generate("github.com", "GitHub", "octocat");
        let assertion = pk.sign_assertion("dGVzdC1jaGFsbGVuZ2U", "https://github.com").unwrap();
        assert_eq!(assertion.sign_count, 1);

        let vk = VaultKey::generate();
        let env = encrypt_passkey_for_sync(&pk, &vk).unwrap();
        let dec = decrypt_passkey_from_sync(&env, &vk).unwrap();
        assert_eq!(dec.rp_id, "github.com");
        assert_eq!(dec.sign_count, 1);
    }

    #[test]
    fn test_hardware_pairing_and_approval() {
        let resp = yubikey_hmac_sha1_response(b"secret-slot-key", b"challenge-32-bytes").unwrap();
        assert_eq!(resp.len(), 20);

        let prf_key = derive_fido2_prf_unlock_key(&[0x55u8; 32], b"salt");
        assert_eq!(prf_key.len(), 32);

        let pairing = DevicePairingSession::start("Workstation");
        assert!(pairing.to_qr_uri().starts_with("pangolin://pair?sid="));

        let mut req = PasswordlessApprovalRequest::new("Laptop");
        assert_eq!(req.status, ApprovalStatus::Pending);
        req.approve();
        assert_eq!(req.status, ApprovalStatus::Approved);
    }
}

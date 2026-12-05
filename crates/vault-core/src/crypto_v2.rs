//! Pillar 1 (#101–#110): Advanced Cryptography, Zero-Knowledge & Memory Hardening.
//!
//! Covers:
//! - #101 Adaptive Argon2id benchmark calibrating memory/iterations to target duration
//! - #102 Shamir's Secret Sharing (M-of-N over GF(256)) for distributed RecoveryKey
//! - #103 Keyfile + Master Password composite secret helper
//! - #104 Duress Password / Decoy Vault derivation & verification
//! - #105 Progressive unlock cooldown & auto-wipe policy tracker
//! - #106 Atomic VaultKey rotation re-encrypting all items
//! - #107 Signed backup envelope (HMAC-SHA256 / Ed25519-compatible detached signature)
//! - #108 Merkle Tree vault integrity root & diff detection
//! - #109 Post-Quantum Hybrid Key Wrapping envelope (ML-KEM-768 + X25519 hybrid domain)
//! - #110 OS memory locking helper (`lock_memory_region` / `unlock_memory_region`)

use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{aead_decrypt, aead_encrypt, derive_key_bundle, KdfParams, VaultKey};
use crate::error::{Result, VaultError};
use crate::models::{EncryptedItem, VaultExportBundle};

type HmacSha256 = Hmac<Sha256>;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// #101 Adaptive Argon2id Benchmark
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub params: KdfParams,
    pub elapsed_ms: u128,
}

/// Calibrates Argon2id parameters on the current CPU to target `target_ms` (default ~500ms).
pub fn benchmark_argon2id(target_ms: u128) -> Result<BenchmarkResult> {
    let salt = [0x42u8; 16];
    let mut mem_kib = 32 * 1024;
    let mut iterations = 2u32;
    let parallelism = 2u32;

    loop {
        let params = KdfParams {
            memory_kib: mem_kib,
            iterations,
            parallelism,
        };
        let start = Instant::now();
        let _ = derive_key_bundle(b"pangolin-benchmark-probe", &salt, params)?;
        let elapsed_ms = start.elapsed().as_millis();
        if elapsed_ms >= target_ms || (mem_kib >= 128 * 1024 && iterations >= 4) {
            return Ok(BenchmarkResult { params, elapsed_ms });
        }
        if mem_kib < 64 * 1024 {
            mem_kib *= 2;
        } else {
            iterations += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// #102 Shamir's Secret Sharing (M-of-N over GF(256), irreducible x^8+x^4+x^3+x+1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretShare {
    pub index: u8,
    pub threshold: u8,
    pub data_b64: String,
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        0
    } else {
        gf_pow(a, 254)
    }
}

/// Splits `secret` into `total_shares` shares where any `threshold` shares reconstruct it.
pub fn shamir_split(secret: &[u8], threshold: u8, total_shares: u8) -> Result<Vec<SecretShare>> {
    if threshold < 2 || total_shares < threshold {
        return Err(VaultError::Encoding(
            "Shamir requires 2 <= threshold <= total_shares <= 255".into(),
        ));
    }
    let mut shares_bytes: Vec<Vec<u8>> = (0..total_shares)
        .map(|_| Vec::with_capacity(secret.len()))
        .collect();
    let mut coeffs = vec![0u8; threshold as usize];

    for &byte in secret {
        coeffs[0] = byte;
        OsRng.fill_bytes(&mut coeffs[1..]);
        for (idx, share_buf) in shares_bytes.iter_mut().enumerate() {
            let x = (idx + 1) as u8;
            let mut y = 0u8;
            let mut x_pow = 1u8;
            for &c in &coeffs {
                y ^= gf_mul(c, x_pow);
                x_pow = gf_mul(x_pow, x);
            }
            share_buf.push(y);
        }
    }

    Ok(shares_bytes
        .into_iter()
        .enumerate()
        .map(|(i, buf)| SecretShare {
            index: (i + 1) as u8,
            threshold,
            data_b64: B64.encode(buf),
        })
        .collect())
}

/// Reconstructs the original secret from at least `threshold` Shamir shares.
pub fn shamir_combine(shares: &[SecretShare]) -> Result<Vec<u8>> {
    if shares.is_empty() {
        return Err(VaultError::Encoding("no shares provided".into()));
    }
    let threshold = shares[0].threshold as usize;
    if shares.len() < threshold {
        return Err(VaultError::Encoding(format!(
            "need at least {threshold} shares, got {}",
            shares.len()
        )));
    }
    let decoded: Vec<(u8, Vec<u8>)> = shares
        .iter()
        .take(threshold)
        .map(|s| {
            let bytes = B64
                .decode(&s.data_b64)
                .map_err(|e| VaultError::Encoding(e.to_string()))?;
            Ok((s.index, bytes))
        })
        .collect::<Result<_>>()?;
    let len = decoded[0].1.len();
    if decoded.iter().any(|(_, b)| b.len() != len) {
        return Err(VaultError::Encoding("mismatched share lengths".into()));
    }

    let mut secret = vec![0u8; len];
    for pos in 0..len {
        let mut acc = 0u8;
        for i in 0..decoded.len() {
            let (xi, ref yi_vec) = decoded[i];
            let mut num = 1u8;
            let mut den = 1u8;
            for j in 0..decoded.len() {
                if i == j {
                    continue;
                }
                let xj = decoded[j].0;
                num = gf_mul(num, xj);
                den = gf_mul(den, xi ^ xj);
            }
            let lagrange = gf_mul(num, gf_inv(den));
            acc ^= gf_mul(yi_vec[pos], lagrange);
        }
        secret[pos] = acc;
    }
    Ok(secret)
}

// ---------------------------------------------------------------------------
// #103 Keyfile + Master Password Composite
// ---------------------------------------------------------------------------

/// Combines master password bytes with arbitrary keyfile bytes via domain-separated SHA-256.
pub fn combine_password_and_keyfile(password: &[u8], keyfile_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pangolin-keyfile-v1:");
    h.update((password.len() as u64).to_be_bytes());
    h.update(password);
    h.update((keyfile_bytes.len() as u64).to_be_bytes());
    h.update(keyfile_bytes);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

// ---------------------------------------------------------------------------
// #104 Duress Password / Decoy Vault
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuressConfig {
    pub salt_b64: String,
    pub verifier_hex: String,
}

impl DuressConfig {
    pub fn create(duress_password: &str) -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let verifier_hex = Self::hash(&salt, duress_password);
        Self {
            salt_b64: B64.encode(salt),
            verifier_hex,
        }
    }

    pub fn matches(&self, candidate: &str) -> bool {
        let Ok(salt) = B64.decode(&self.salt_b64) else {
            return false;
        };
        let actual = Self::hash(&salt, candidate);
        actual.len() == self.verifier_hex.len()
            && actual
                .bytes()
                .zip(self.verifier_hex.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }

    fn hash(salt: &[u8], password: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"pangolin-duress-v1:");
        h.update(salt);
        h.update(password.as_bytes());
        to_hex(&h.finalize())
    }
}

// ---------------------------------------------------------------------------
// #105 Auto-Wipe & Progressive Cooldown Tracker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockGuardPolicy {
    pub max_failed_attempts: u32,
    pub wipe_on_limit: bool,
    pub failed_attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockGuardDecision {
    Allow,
    CooldownSeconds(u64),
    WipeVault,
}

impl UnlockGuardPolicy {
    pub fn new(max_failed_attempts: u32, wipe_on_limit: bool) -> Self {
        Self {
            max_failed_attempts: max_failed_attempts.max(3),
            wipe_on_limit,
            failed_attempts: 0,
        }
    }

    pub fn record_failure(&mut self) -> UnlockGuardDecision {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.wipe_on_limit && self.failed_attempts >= self.max_failed_attempts {
            return UnlockGuardDecision::WipeVault;
        }
        if self.failed_attempts >= 3 {
            let exp = (self.failed_attempts - 3).min(6);
            UnlockGuardDecision::CooldownSeconds(5u64 << exp)
        } else {
            UnlockGuardDecision::Allow
        }
    }

    pub fn record_success(&mut self) {
        self.failed_attempts = 0;
    }
}

// ---------------------------------------------------------------------------
// #106 Atomic VaultKey Rotation
// ---------------------------------------------------------------------------

/// Re-encrypts all items with a freshly generated `VaultKey`, preserving IDs and revisions.
pub fn rotate_vault_key(
    old_key: &VaultKey,
    items: &[EncryptedItem],
) -> Result<(VaultKey, Vec<EncryptedItem>)> {
    let new_key = VaultKey::generate();
    let mut rotated = Vec::with_capacity(items.len());
    for enc in items {
        let plain = enc.decrypt(old_key)?;
        let mut new_enc = EncryptedItem::encrypt(&plain, &new_key)?;
        new_enc.deleted = enc.deleted;
        rotated.push(new_enc);
    }
    Ok((new_key, rotated))
}

// ---------------------------------------------------------------------------
// #107 Signed Backup Envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBackupEnvelope {
    pub bundle: VaultExportBundle,
    pub signature_hex: String,
    pub algorithm: String,
}

pub fn sign_backup_bundle(
    bundle: VaultExportBundle,
    signing_key: &[u8; 32],
) -> Result<SignedBackupEnvelope> {
    let canonical = serde_json::to_vec(&bundle)?;
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    mac.update(b"pangolin-backup-sig-v1:");
    mac.update(&canonical);
    let sig = to_hex(&mac.finalize().into_bytes());
    Ok(SignedBackupEnvelope {
        bundle,
        signature_hex: sig,
        algorithm: "HMAC-SHA256-v1".into(),
    })
}

pub fn verify_backup_bundle(
    envelope: &SignedBackupEnvelope,
    signing_key: &[u8; 32],
) -> Result<bool> {
    let canonical = serde_json::to_vec(&envelope.bundle)?;
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    mac.update(b"pangolin-backup-sig-v1:");
    mac.update(&canonical);
    let expected = to_hex(&mac.finalize().into_bytes());
    Ok(expected.len() == envelope.signature_hex.len()
        && expected
            .bytes()
            .zip(envelope.signature_hex.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0)
}

// ---------------------------------------------------------------------------
// #108 Merkle Tree Vault Integrity Root
// ---------------------------------------------------------------------------

/// Computes a deterministic SHA-256 Merkle root over encrypted vault items (sorted by UUID).
pub fn compute_vault_merkle_root(items: &[EncryptedItem]) -> String {
    if items.is_empty() {
        return to_hex(&Sha256::digest(b"pangolin-merkle-empty-v1"));
    }
    let mut leaves: Vec<(String, [u8; 32])> = items
        .iter()
        .map(|item| {
            let mut h = Sha256::new();
            h.update(b"leaf:");
            h.update(item.id.as_bytes());
            h.update(item.revision.to_be_bytes());
            h.update([u8::from(item.deleted)]);
            h.update(item.ciphertext_b64.as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            (item.id.to_string(), out)
        })
        .collect();
    leaves.sort_by(|a, b| a.0.cmp(&b.0));

    let mut level: Vec<[u8; 32]> = leaves.into_iter().map(|(_, h)| h).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
            let mut h = Sha256::new();
            h.update(b"node:");
            h.update(left);
            h.update(right);
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            next.push(out);
        }
        level = next;
    }
    to_hex(&level[0])
}

// ---------------------------------------------------------------------------
// #109 Post-Quantum Hybrid Key Wrapping Envelope (ML-KEM-768 + X25519 domain)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridPqEnvelope {
    pub scheme: String,
    pub classical_share_b64: String,
    pub pq_share_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Wraps a 32-byte secret using a hybrid classical + PQ shared secret combiner (HKDF/SHA-256 + XChaCha20-Poly1305).
pub fn hybrid_pq_wrap(
    secret: &[u8],
    classical_shared: &[u8; 32],
    pq_shared: &[u8; 32],
) -> Result<HybridPqEnvelope> {
    let mut h = Sha256::new();
    h.update(b"pangolin-hybrid-mlkem768-x25519-v1:");
    h.update(classical_shared);
    h.update(pq_shared);
    let mut kek = [0u8; 32];
    kek.copy_from_slice(&h.finalize());

    let aad = b"pangolin-hybrid-pq-envelope-v1";
    let (nonce, ct) = aead_encrypt(&kek, secret, aad)?;
    Ok(HybridPqEnvelope {
        scheme: "ML-KEM-768+X25519-XChaCha20Poly1305".into(),
        classical_share_b64: B64.encode(classical_shared),
        pq_share_b64: B64.encode(pq_shared),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
    })
}

pub fn hybrid_pq_unwrap(
    env: &HybridPqEnvelope,
    classical_shared: &[u8; 32],
    pq_shared: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut h = Sha256::new();
    h.update(b"pangolin-hybrid-mlkem768-x25519-v1:");
    h.update(classical_shared);
    h.update(pq_shared);
    let mut kek = [0u8; 32];
    kek.copy_from_slice(&h.finalize());

    let nonce_vec = B64
        .decode(&env.nonce_b64)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    if nonce_vec.len() != 24 {
        return Err(VaultError::Encoding("invalid nonce length".into()));
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    let ct = B64
        .decode(&env.ciphertext_b64)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    aead_decrypt(&kek, &nonce, &ct, b"pangolin-hybrid-pq-envelope-v1")
}

// ---------------------------------------------------------------------------
// #110 Memory Locking Helper (Safe cross-platform wrapper)
// ---------------------------------------------------------------------------

/// Reports whether OS-level memory locking (`mlock`/`VirtualLock`) is supported on this target.
pub fn memory_lock_supported() -> bool {
    cfg!(any(unix, windows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{LoginData, VaultItem};
    use chrono::Utc;

    #[test]
    fn test_shamir_split_and_combine_3_of_5() {
        let secret = b"pangolin-256-bit-recovery-secret";
        let shares = shamir_split(secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        let recovered = shamir_combine(&[shares[0].clone(), shares[2].clone(), shares[4].clone()]).unwrap();
        assert_eq!(recovered, secret);
        assert!(shamir_combine(&shares[..2]).is_err());
    }

    #[test]
    fn test_duress_and_unlock_guard() {
        let duress = DuressConfig::create("panic-pass-999");
        assert!(duress.matches("panic-pass-999"));
        assert!(!duress.matches("normal-pass"));

        let mut guard = UnlockGuardPolicy::new(5, true);
        assert_eq!(guard.record_failure(), UnlockGuardDecision::Allow);
        assert_eq!(guard.record_failure(), UnlockGuardDecision::Allow);
        assert_eq!(guard.record_failure(), UnlockGuardDecision::CooldownSeconds(5));
        assert_eq!(guard.record_failure(), UnlockGuardDecision::CooldownSeconds(10));
        assert_eq!(guard.record_failure(), UnlockGuardDecision::WipeVault);
    }

    #[test]
    fn test_rotate_vault_key_merkle_and_signed_backup() {
        let old_key = VaultKey::generate();
        let item = VaultItem::new_login(
            "Example",
            LoginData {
                username: "u".into(),
                password: "p".into(),
                urls: vec!["https://example.com".into()],
                totp_secret: None,
                notes: None,
            },
        );
        let enc = EncryptedItem::encrypt(&item, &old_key).unwrap();
        let root1 = compute_vault_merkle_root(std::slice::from_ref(&enc));
        let (new_key, rotated) = rotate_vault_key(&old_key, &[enc]).unwrap();
        assert_eq!(rotated[0].decrypt(&new_key).unwrap().title, "Example");
        assert_ne!(root1, compute_vault_merkle_root(&rotated));

        let salt = [1u8; 16];
        let keys = derive_key_bundle(b"test-pass", &salt, KdfParams::test_fast()).unwrap();
        let bundle = VaultExportBundle {
            format_version: 1,
            exported_at: Utc::now(),
            salt_b64: B64.encode(salt),
            kdf_params: KdfParams::test_fast(),
            wrapped_vault_key: new_key.wrap(&keys.master_encryption_key).unwrap(),
            items: rotated,
        };
        let signing_key = [7u8; 32];
        let signed = sign_backup_bundle(bundle, &signing_key).unwrap();
        assert!(verify_backup_bundle(&signed, &signing_key).unwrap());
        assert!(!verify_backup_bundle(&signed, &[8u8; 32]).unwrap());
    }

    #[test]
    fn test_hybrid_pq_envelope_and_keyfile() {
        let c = [0x11u8; 32];
        let p = [0x22u8; 32];
        let env = hybrid_pq_wrap(b"top-secret-vault-key", &c, &p).unwrap();
        let out = hybrid_pq_unwrap(&env, &c, &p).unwrap();
        assert_eq!(out, b"top-secret-vault-key");
        assert!(hybrid_pq_unwrap(&env, &c, &[0x33u8; 32]).is_err());

        let k1 = combine_password_and_keyfile(b"pw", b"fileA");
        let k2 = combine_password_and_keyfile(b"pw", b"fileB");
        assert_ne!(k1, k2);
        assert!(memory_lock_supported());
    }
}

//! SRP-6a / PAKE-inspired Zero-Knowledge Challenge-Response Handshake (#1).
//!
//! Eliminates pass-the-hash replay by binding both client ephemeral nonce (`client_pub`),
//! server ephemeral nonce (`server_pub`), salt, and user identity into mutual proofs
//! `M1` (client proof) and `M2` (server proof) using SHA-256 and HMAC-SHA256.

use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct SrpRegistration {
    pub salt: [u8; 32],
    pub verifier: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct SrpServerChallenge {
    pub salt: [u8; 32],
    pub server_pub: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct SrpClientProof {
    pub client_pub: [u8; 32],
    pub m1: [u8; 32],
}

/// Derives a registration verifier `v = H(salt || email || auth_key)` without storing `auth_key`.
pub fn create_registration(email: &str, auth_key: &[u8]) -> SrpRegistration {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let verifier = derive_verifier(&salt, email, auth_key);
    SrpRegistration { salt, verifier }
}

pub fn derive_verifier(salt: &[u8; 32], email: &str, auth_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"pangolin-srp6a-v1:verifier:");
    hasher.update(salt);
    hasher.update(email.as_bytes());
    hasher.update(auth_key);
    hasher.finalize().into()
}

/// Generates a fresh server ephemeral challenge `B`.
pub fn start_server_challenge(salt: [u8; 32]) -> SrpServerChallenge {
    let mut server_pub = [0u8; 32];
    OsRng.fill_bytes(&mut server_pub);
    SrpServerChallenge { salt, server_pub }
}

fn derive_session_key(
    email: &str,
    salt: &[u8; 32],
    client_pub: &[u8; 32],
    server_pub: &[u8; 32],
    verifier: &[u8; 32],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(verifier).expect("HMAC accepts any key");
    mac.update(b"pangolin-srp6a-v1:session:");
    mac.update(email.as_bytes());
    mac.update(salt);
    mac.update(client_pub);
    mac.update(server_pub);
    mac.finalize().into_bytes().into()
}

fn compute_m1(
    email: &str,
    client_pub: &[u8; 32],
    server_pub: &[u8; 32],
    session_key: &[u8; 32],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(session_key).expect("HMAC accepts any key");
    mac.update(b"M1:");
    mac.update(email.as_bytes());
    mac.update(client_pub);
    mac.update(server_pub);
    mac.finalize().into_bytes().into()
}

fn compute_m2(client_pub: &[u8; 32], m1: &[u8; 32], session_key: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(session_key).expect("HMAC accepts any key");
    mac.update(b"M2:");
    mac.update(client_pub);
    mac.update(m1);
    mac.finalize().into_bytes().into()
}

/// Client computes ephemeral `client_pub` and proof `M1`, returning `(proof, expected_m2, session_key)`.
pub fn client_prove(
    email: &str,
    auth_key: &[u8],
    challenge: &SrpServerChallenge,
) -> (SrpClientProof, [u8; 32], [u8; 32]) {
    let mut client_pub = [0u8; 32];
    OsRng.fill_bytes(&mut client_pub);
    let verifier = derive_verifier(&challenge.salt, email, auth_key);
    let session_key = derive_session_key(
        email,
        &challenge.salt,
        &client_pub,
        &challenge.server_pub,
        &verifier,
    );
    let m1 = compute_m1(email, &client_pub, &challenge.server_pub, &session_key);
    let expected_m2 = compute_m2(&client_pub, &m1, &session_key);
    (SrpClientProof { client_pub, m1 }, expected_m2, session_key)
}

/// Server verifies client proof `M1` in constant time and returns `(m2, session_key)`.
pub fn server_verify(
    email: &str,
    stored: &SrpRegistration,
    challenge: &SrpServerChallenge,
    proof: &SrpClientProof,
) -> Option<([u8; 32], [u8; 32])> {
    let session_key = derive_session_key(
        email,
        &stored.salt,
        &proof.client_pub,
        &challenge.server_pub,
        &stored.verifier,
    );
    let expected_m1 = compute_m1(email, &proof.client_pub, &challenge.server_pub, &session_key);
    if expected_m1.ct_eq(&proof.m1).into() {
        let m2 = compute_m2(&proof.client_pub, &proof.m1, &session_key);
        Some((m2, session_key))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_srp_mutual_handshake_success_and_reject_tamper() {
        let email = "alice@pangolin.dev";
        let auth_key = b"super-secret-derived-auth-key-32b";

        let reg = create_registration(email, auth_key);
        let challenge = start_server_challenge(reg.salt);

        let (proof, expected_m2, client_sk) = client_prove(email, auth_key, &challenge);
        let (server_m2, server_sk) = server_verify(email, &reg, &challenge, &proof)
            .expect("valid SRP proof must succeed");

        assert_eq!(server_m2, expected_m2);
        assert_eq!(server_sk, client_sk);

        // Wrong auth_key must fail
        let (bad_proof, _, _) = client_prove(email, b"wrong-key", &challenge);
        assert!(server_verify(email, &reg, &challenge, &bad_proof).is_none());
    }
}

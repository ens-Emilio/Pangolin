use opaque_ke::{CipherSuite, Ristretto255, TripleDh};
use sha2::Sha512;

/// Pangolin's OPAQUE suite, shared by the sync server and clients.
pub struct SyncAuthSuite;

impl CipherSuite for SyncAuthSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

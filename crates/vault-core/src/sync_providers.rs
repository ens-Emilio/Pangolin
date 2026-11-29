use serde::{Deserialize, Serialize};

// Feature #66: LAN / P2P direct encrypted sync announcement & envelope
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanPeerAnnouncement {
    pub peer_id: String,
    pub host: String,
    pub port: u16,
    pub vault_revision: u64,
    pub fingerprint_sha256: String,
}

// Feature #67: External E2E encrypted sync providers (WebDAV, S3, Drive, Dropbox)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum SyncProviderConfig {
    PangolinServer { base_url: String },
    WebDav { endpoint: String, username: String },
    S3Compatible { endpoint: String, bucket: String, region: String },
    LanP2p { listen_port: u16 },
}

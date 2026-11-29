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
    GoogleDrive { folder_id: String },
    Dropbox { remote_path: String },
    LanP2p { listen_port: u16 },
}

/// Broadcasts a LAN peer announcement over UDP (`255.255.255.255:<port>`) for local discovery (#66).
pub fn broadcast_lan_peer(announcement: &LanPeerAnnouncement, port: u16) -> std::io::Result<usize> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.set_broadcast(true)?;
    let payload = serde_json::to_vec(announcement)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    socket.send_to(&payload, format!("255.255.255.255:{}", port))
}

/// Builds the remote object URL for E2E-encrypted vault blob upload/download (#67).
pub fn build_provider_blob_url(config: &SyncProviderConfig, vault_id: &str) -> String {
    match config {
        SyncProviderConfig::PangolinServer { base_url } => {
            format!("{}/v1/sync/blobs/{}.pangolin", base_url.trim_end_matches('/'), vault_id)
        }
        SyncProviderConfig::WebDav { endpoint, .. } => {
            format!("{}/{}.pangolin", endpoint.trim_end_matches('/'), vault_id)
        }
        SyncProviderConfig::S3Compatible { endpoint, bucket, .. } => {
            format!("{}/{}/{}.pangolin", endpoint.trim_end_matches('/'), bucket, vault_id)
        }
        SyncProviderConfig::GoogleDrive { folder_id } => {
            format!("https://www.googleapis.com/upload/drive/v3/files?parents={}&name={}.pangolin", folder_id, vault_id)
        }
        SyncProviderConfig::Dropbox { remote_path } => {
            format!("https://content.dropboxapi.com/2/files/upload?path={}/{}.pangolin", remote_path.trim_end_matches('/'), vault_id)
        }
        SyncProviderConfig::LanP2p { listen_port } => {
            format!("lan://0.0.0.0:{}/{}.pangolin", listen_port, vault_id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_blob_urls() {
        let wd = SyncProviderConfig::WebDav {
            endpoint: "https://cloud.example.com/remote.php/dav/files/alice/".into(),
            username: "alice".into(),
        };
        assert_eq!(
            build_provider_blob_url(&wd, "personal"),
            "https://cloud.example.com/remote.php/dav/files/alice/personal.pangolin"
        );
        let s3 = SyncProviderConfig::S3Compatible {
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            bucket: "pangolin-vaults".into(),
            region: "us-east-1".into(),
        };
        assert_eq!(
            build_provider_blob_url(&s3, "work"),
            "https://s3.us-east-1.amazonaws.com/pangolin-vaults/work.pangolin"
        );
    }
}

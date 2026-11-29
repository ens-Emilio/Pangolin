//! Minimal OpenSSH `ssh-agent` wire-protocol server (#19, #77).
//!
//! Implements framing (`u32 big-endian length || u8 type || payload`) for:
//! - `SSH_AGENTC_REQUEST_IDENTITIES` (11) -> `SSH_AGENT_IDENTITIES_ANSWER` (12)
//! - `SSH_AGENTC_SIGN_REQUEST` (13) -> `SSH_AGENT_SIGN_RESPONSE` (14) / `SSH_AGENT_FAILURE` (5)

use std::sync::{Arc, RwLock};

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub key_blob: Vec<u8>,
    pub comment: String,
}

#[derive(Default, Clone)]
pub struct SshAgentStore {
    identities: Arc<RwLock<Vec<AgentIdentity>>>,
}

impl SshAgentStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_identity(&self, key_blob: Vec<u8>, comment: impl Into<String>) {
        if let Ok(mut guard) = self.identities.write() {
            guard.push(AgentIdentity {
                key_blob,
                comment: comment.into(),
            });
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.identities.write() {
            guard.clear();
        }
    }

    pub fn list(&self) -> Vec<AgentIdentity> {
        self.identities
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn frame_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let total_len = (1 + body.len()) as u32;
    let mut out = Vec::with_capacity(4 + 1 + body.len());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(body);
    out
}

/// Processes a single unframed SSH agent request payload (`msg_type || body`)
/// and returns a framed SSH agent response (`u32 len || msg_type || body`).
pub fn handle_agent_request(store: &SshAgentStore, request: &[u8]) -> Vec<u8> {
    if request.is_empty() {
        return frame_message(SSH_AGENT_FAILURE, &[]);
    }

    match request[0] {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let ids = store.list();
            let mut body = Vec::new();
            body.extend_from_slice(&(ids.len() as u32).to_be_bytes());
            for id in ids {
                write_ssh_string(&mut body, &id.key_blob);
                write_ssh_string(&mut body, id.comment.as_bytes());
            }
            frame_message(SSH_AGENT_IDENTITIES_ANSWER, &body)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            // Signing requires unlocked Ed25519 private key material; fail safely when not loaded.
            frame_message(SSH_AGENT_FAILURE, &[])
        }
        _ => frame_message(SSH_AGENT_FAILURE, &[]),
    }
}

/// Serves `SSH_AUTH_SOCK` on a Unix domain socket until cancelled.
#[cfg(unix)]
pub async fn serve_unix_socket(
    socket_path: &std::path::Path,
    store: SshAgentStore,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let store_clone = store.clone();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 4];
            while stream.read_exact(&mut len_buf).await.is_ok() {
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 || len > 256 * 1024 {
                    break;
                }
                let mut payload = vec![0u8; len];
                if stream.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let resp = handle_agent_request(&store_clone, &payload);
                if stream.write_all(&resp).await.is_err() {
                    break;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssh_agent_request_identities_wire_format() {
        let store = SshAgentStore::new();
        store.add_identity(b"ssh-ed25519-test-blob".to_vec(), "work@pangolin");

        let resp = handle_agent_request(&store, &[SSH_AGENTC_REQUEST_IDENTITIES]);
        assert!(resp.len() > 9);
        assert_eq!(resp[4], SSH_AGENT_IDENTITIES_ANSWER);
        let count = u32::from_be_bytes([resp[5], resp[6], resp[7], resp[8]]);
        assert_eq!(count, 1);

        let fail = handle_agent_request(&store, &[99]);
        assert_eq!(fail[4], SSH_AGENT_FAILURE);
    }
}

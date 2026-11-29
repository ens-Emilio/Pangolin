use serde::{Deserialize, Serialize};

// Feature #84: Local IPC request/response protocol (Unix Domain Socket / Named Pipe)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Lock,
    ListSshIdentities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    pub unlocked: bool,
}

// Feature #77: SSH Agent identity representation served by vault-daemon
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshAgentIdentity {
    pub comment: String,
    pub public_key_openssh: String,
    pub fingerprint_sha256: String,
}

pub fn handle_ipc_request(req: IpcRequest, unlocked: bool) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse {
            ok: true,
            message: "pong".into(),
            unlocked,
        },
        IpcRequest::Status => IpcResponse {
            ok: true,
            message: if unlocked { "unlocked" } else { "locked" }.into(),
            unlocked,
        },
        IpcRequest::Lock => IpcResponse {
            ok: true,
            message: "locked".into(),
            unlocked: false,
        },
        IpcRequest::ListSshIdentities => IpcResponse {
            ok: unlocked,
            message: if unlocked {
                "ssh_agent_ready"
            } else {
                "vault_locked"
            }
            .into(),
            unlocked,
        },
    }
}

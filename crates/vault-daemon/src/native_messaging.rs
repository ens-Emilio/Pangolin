use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::session::SessionManager;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeRequest {
    Status,
    Lock,
    ListForOrigin { origin: String },
    GetCredentials { item_id: Uuid },
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeResponse {
    Status { unlocked: bool },
    Ok,
    Items { items: Vec<vault_core::ItemMetadata> },
    Credentials { username: String, password: String },
    Error { message: String },
}

pub fn read_native_message<R: Read>(reader: &mut R) -> io::Result<Option<NativeRequest>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    let req: NativeRequest = serde_json::from_slice(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(req))
}

pub fn write_native_message<W: Write>(writer: &mut W, resp: &NativeResponse) -> io::Result<()> {
    let payload = serde_json::to_vec(resp)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&payload)?;
    writer.flush()
}

pub fn handle_native_request(session: &SessionManager, req: NativeRequest) -> NativeResponse {
    match req {
        NativeRequest::Status => NativeResponse::Status {
            unlocked: session.is_unlocked(),
        },
        NativeRequest::Lock => {
            session.lock();
            NativeResponse::Ok
        }
        NativeRequest::ListForOrigin { origin } => match session.list_for_origin(&origin) {
            Ok(items) => NativeResponse::Items { items },
            Err(e) => NativeResponse::Error {
                message: e.to_string(),
            },
        },
        NativeRequest::GetCredentials { item_id } => match session.decrypt_item(item_id) {
            Ok(item) => match &item.payload {
                vault_core::VaultItemPayload::Login(l) => NativeResponse::Credentials {
                    username: l.username.clone(),
                    password: l.password.clone(),
                },
                _ => NativeResponse::Error {
                    message: "item is not a login".into(),
                },
            },
            Err(e) => NativeResponse::Error {
                message: e.to_string(),
            },
        },
    }
}

use std::sync::OnceLock;
use std::time::Duration;

use jni::{
    objects::{JObject, JString},
    sys::jstring,
    JNIEnv,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::*;

static VAULT: OnceLock<DesktopVaultState> = OnceLock::new();
const AUTO_LOCK: Duration = Duration::from_secs(300);

pub(crate) fn open_vault(path: Result<PathBuf, String>) -> DesktopVaultState {
    match path {
        Ok(path) => VAULT
            .get_or_init(|| DesktopVaultState::open(Ok(path)))
            .clone(),
        Err(error) => DesktopVaultState::open(Err(error)),
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Request {
    Status,
    Unlock {
        password: String,
    },
    List {
        scope: String,
    },
    Credential {
        scope: String,
        id: Uuid,
    },
    Save {
        scope: String,
        title: String,
        username: String,
        password: String,
    },
}

fn process(path: PathBuf, request: Request) -> Result<Value, String> {
    let backend = open_vault(Ok(path));
    let mut vault = backend.inner.lock().map_err(|_| "vault unavailable")?;
    if vault
        .last_unlock
        .is_some_and(|time| time.elapsed() >= AUTO_LOCK)
    {
        vault.vault_key = None;
        vault.last_unlock = None;
    }

    let (scope, selected, save) = match request {
        Request::Status => return Ok(json!({ "unlocked": vault.vault_key.is_some() })),
        Request::Unlock { password } => {
            unlock_password(&mut vault, password)?;
            return Ok(json!({ "unlocked": true }));
        }
        Request::List { scope } => (scope, None, None),
        Request::Credential { scope, id } => (scope, Some(id), None),
        Request::Save {
            scope,
            title,
            username,
            password,
        } => (scope, None, Some((title, username, password))),
    };

    if !scope.starts_with("androidapp://") || scope.len() > 1024 {
        return Err("invalid autofill scope".into());
    }
    let key = vault.vault_key.as_ref().ok_or("vault is locked")?;
    let mut matches = Vec::new();
    for (index, encrypted) in vault
        .encrypted_items
        .iter()
        .enumerate()
        .filter(|(_, item)| !item.deleted)
    {
        let item = encrypted.decrypt(key).map_err(|error| error.to_string())?;
        if item.urls().iter().any(|url| url == &scope) {
            matches.push((index, item));
        }
    }
    if let Some(id) = selected {
        let item = matches
            .iter()
            .find(|(_, item)| item.id == id)
            .map(|(_, item)| item)
            .ok_or("credential unavailable")?;
        let VaultItemPayload::Login(login) = &item.payload else {
            return Err("item is not a login".into());
        };
        return Ok(json!({ "username": login.username, "password": login.password }));
    }

    let Some((title, username, password)) = save else {
        let items: Vec<_> = matches
            .iter()
            .take(20)
            .filter_map(|(_, item)| {
                let VaultItemPayload::Login(login) = &item.payload else {
                    return None;
                };
                Some(json!({ "id": item.id, "username": login.username }))
            })
            .collect();
        return Ok(json!({ "items": items }));
    };

    let mut next = vault.clone();
    if let Some((index, mut item)) = matches.into_iter().find(|(_, item)| {
        matches!(&item.payload, VaultItemPayload::Login(login) if login.username == username)
    }) {
        let VaultItemPayload::Login(login) = &mut item.payload else {
            return Err("item is not a login".into());
        };
        if login.password != password {
            item.updated_at = Utc::now();
            item.revision += 1;
            item.password_history.insert(0, PasswordHistoryEntry {
                pw: std::mem::replace(&mut login.password, password),
                at: item.updated_at.to_rfc3339(),
            });
            item.password_history.truncate(10);
            next.encrypted_items[index] = EncryptedItem::encrypt(&item, key).map_err(|error| error.to_string())?;
        }
    } else {
        let item = VaultItem::new_login(title, LoginData {
            username, password, urls: vec![scope], totp_secret: None, notes: None,
        });
        next.encrypted_items.push(EncryptedItem::encrypt(&item, key).map_err(|error| error.to_string())?);
    }
    next.persist()?;
    *vault = next;
    Ok(json!({ "saved": true }))
}

#[no_mangle]
pub extern "system" fn Java_org_pangolin_vault_AndroidVault_exchange(
    mut env: JNIEnv,
    _object: JObject,
    path: JString,
    payload: JString,
) -> jstring {
    let response = (|| -> Result<Value, String> {
        let path: String = env
            .get_string(&path)
            .map_err(|error| error.to_string())?
            .into();
        let payload = Zeroizing::new(String::from(
            env.get_string(&payload)
                .map_err(|error| error.to_string())?,
        ));
        let request = serde_json::from_str(&payload).map_err(|error| error.to_string())?;
        process(PathBuf::from(path), request)
    })()
    .unwrap_or_else(|error| json!({ "error": error }));
    env.new_string(response.to_string())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}

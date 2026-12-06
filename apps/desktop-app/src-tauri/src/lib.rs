use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tauri::{Manager, State};
use uuid::Uuid;
use vault_core::models::PasswordHistoryEntry;
use vault_core::{
    audit_vault_items, derive_key_bundle, generate_salt, AuditReport, EncryptedItem, KdfParams,
    LoginData, RecoveryKey, SecureNoteData, VaultExportBundle, VaultItem, VaultItemPayload,
    VaultKey, WrappedVaultKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(target_os = "android")]
mod android;
mod mobile_bridge;
mod native_os;
mod tools;
pub use tools::PlatformCapabilities;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedVaultFile {
    format_version: u8,
    salt_b64: String,
    kdf_params: KdfParams,
    wrapped_vault_key: WrappedVaultKey,
    #[serde(default)]
    recovery_wrapped_vault_key: Option<WrappedVaultKey>,
    items: Vec<EncryptedItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatusResponse {
    pub initialized: bool,
    pub has_recovery_key: bool,
    pub unlocked: bool,
    pub storage_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateVaultResponse {
    pub salt_b64: String,
    pub recovery_key: String,
}

#[derive(Clone)]
pub struct DesktopVaultState {
    inner: Arc<Mutex<VaultMemory>>,
}

#[derive(Clone)]
struct VaultMemory {
    storage_path: Option<PathBuf>,
    storage_error: Option<String>,
    salt_b64: Option<String>,
    kdf_params: KdfParams,
    wrapped_vault_key: Option<WrappedVaultKey>,
    recovery_wrapped_vault_key: Option<WrappedVaultKey>,
    vault_key: Option<VaultKey>,
    last_unlock: Option<Instant>,
    encrypted_items: Vec<EncryptedItem>,
}

impl Default for DesktopVaultState {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VaultMemory {
                storage_path: None,
                storage_error: None,
                salt_b64: None,
                kdf_params: KdfParams::desktop_default(),
                wrapped_vault_key: None,
                recovery_wrapped_vault_key: None,
                vault_key: None,
                last_unlock: None,
                encrypted_items: Vec::new(),
            })),
        }
    }
}

impl DesktopVaultState {
    fn open(path: Result<PathBuf, String>) -> Self {
        let state = Self::default();
        {
            let mut vault = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            vault.storage_error = path.and_then(|path| vault.load_from_disk(path)).err();
        }
        state
    }
}

impl VaultMemory {
    fn check_storage(&self) -> Result<&PathBuf, String> {
        if let Some(error) = &self.storage_error {
            return Err(error.clone());
        }
        self.storage_path.as_ref().ok_or_else(|| "vault storage unavailable".into())
    }

    fn persist(&self) -> Result<(), String> {
        self.write_to_disk(false)
    }

    fn write_to_disk(&self, create: bool) -> Result<(), String> {
        let path = self.check_storage()?;
        let parent = path.parent().ok_or("invalid vault path")?;
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;

        let payload = PersistedVaultFile {
            format_version: 1,
            salt_b64: self.salt_b64.clone().ok_or("missing vault salt")?,
            kdf_params: self.kdf_params,
            wrapped_vault_key: self.wrapped_vault_key.clone().ok_or("missing wrapped key")?,
            recovery_wrapped_vault_key: self.recovery_wrapped_vault_key.clone(),
            items: self.encrypted_items.clone(),
        };

        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
        serde_json::to_writer_pretty(temp.as_file_mut(), &payload).map_err(|e| e.to_string())?;
        temp.flush().map_err(|e| e.to_string())?;
        temp.as_file().sync_all().map_err(|e| e.to_string())?;
        if create {
            temp.persist_noclobber(path).map_err(|e| e.to_string())?;
        } else {
            temp.persist(path).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn load_from_disk(&mut self, path: PathBuf) -> Result<(), String> {
        self.storage_path = Some(path.clone());
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return match path.symlink_metadata() {
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                    _ => Err("Vault file is present but could not be read".into()),
                };
            }
            Err(error) => return Err(format!("Vault file could not be read: {error}")),
        };
        let file = serde_json::from_slice::<PersistedVaultFile>(&bytes)
            .map_err(|error| format!("Vault file could not be decoded: {error}"))?;
        if file.format_version != 1 {
            return Err("Unsupported vault file version".into());
        }
        self.salt_b64 = Some(file.salt_b64);
        self.kdf_params = file.kdf_params;
        self.wrapped_vault_key = Some(file.wrapped_vault_key);
        self.recovery_wrapped_vault_key = file.recovery_wrapped_vault_key;
        self.encrypted_items = file.items;
        Ok(())
    }
}

#[tauri::command]
fn vault_status(state: State<'_, DesktopVaultState>) -> VaultStatusResponse {
    let st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    VaultStatusResponse {
        initialized: st.salt_b64.is_some() && st.wrapped_vault_key.is_some(),
        has_recovery_key: st.recovery_wrapped_vault_key.is_some(),
        unlocked: st.vault_key.is_some(),
        storage_error: st.storage_error.clone(),
    }
}

#[tauri::command]
fn create_vault(
    mut master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<CreateVaultResponse, String> {
    let salt = generate_salt();
    let params = KdfParams::desktop_default();
    let bundle = derive_key_bundle(master_password.as_bytes(), &salt, params);
    master_password.zeroize();
    let bundle = bundle.map_err(|e| e.to_string())?;

    let vk = VaultKey::generate();
    let wrapped = vk
        .wrap(&bundle.master_encryption_key)
        .map_err(|e| e.to_string())?;
    let rk = RecoveryKey::generate();
    let recovery_wrapped = vk
        .wrap_with_recovery_key(&rk)
        .map_err(|e| e.to_string())?;
    let recovery_key_str = rk.to_formatted();

    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.check_storage()?;
    if st.wrapped_vault_key.is_some() {
        return Err("vault already initialized".into());
    }
    let salt_b64 = B64.encode(salt);
    let mut next = st.clone();
    next.salt_b64 = Some(salt_b64.clone());
    next.kdf_params = params;
    next.wrapped_vault_key = Some(wrapped);
    next.recovery_wrapped_vault_key = Some(recovery_wrapped);
    next.vault_key = Some(vk);
    next.last_unlock = Some(Instant::now());
    next.encrypted_items.clear();
    next.write_to_disk(true)?;
    *st = next;

    Ok(CreateVaultResponse {
        salt_b64,
        recovery_key: recovery_key_str,
    })
}

#[tauri::command]
fn unlock_vault(master_password: String, state: State<'_, DesktopVaultState>) -> Result<bool, String> {
    unlock_password(&mut state.inner.lock().unwrap_or_else(|e| e.into_inner()), master_password)?;
    Ok(true)
}

fn unlock_password(st: &mut VaultMemory, master_password: String) -> Result<(), String> {
    let master_password = Zeroizing::new(master_password);
    st.check_storage()?;
    let salt_b64 = st.salt_b64.as_ref().ok_or("vault not initialized")?;
    let wrapped = st.wrapped_vault_key.as_ref().ok_or("vault not initialized")?;
    let salt = B64.decode(salt_b64).map_err(|error| error.to_string())?;
    let bundle = derive_key_bundle(master_password.as_bytes(), &salt, st.kdf_params)
        .map_err(|error| error.to_string())?;
    let key = VaultKey::unwrap(wrapped, &bundle.master_encryption_key)
        .map_err(|error| match error {
            vault_core::VaultError::Decryption => "INVALID_MASTER_PASSWORD".into(),
            other => other.to_string(),
        })?;
    st.vault_key = Some(key);
    st.last_unlock = Some(Instant::now());
    Ok(())
}

#[tauri::command]
fn unlock_with_recovery_key(
    mut recovery_key: String,
    mut new_master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<bool, String> {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let recovery_wrapped = st
        .recovery_wrapped_vault_key
        .as_ref()
        .ok_or("recovery key not configured")?;

    let rk = RecoveryKey::from_formatted(&recovery_key);
    recovery_key.zeroize();
    let rk = rk.map_err(|_| "invalid recovery key format".to_string())?;

    let vk = VaultKey::unwrap_with_recovery_key(recovery_wrapped, &rk)
        .map_err(|_| "invalid recovery key".to_string())?;

    let new_salt = generate_salt();
    let params = KdfParams::desktop_default();
    let bundle = derive_key_bundle(new_master_password.as_bytes(), &new_salt, params);
    new_master_password.zeroize();
    let bundle = bundle.map_err(|e| e.to_string())?;

    let new_wrapped = vk
        .wrap(&bundle.master_encryption_key)
        .map_err(|e| e.to_string())?;

    let mut next = st.clone();
    next.salt_b64 = Some(B64.encode(new_salt));
    next.kdf_params = params;
    next.wrapped_vault_key = Some(new_wrapped);
    next.vault_key = Some(vk);
    next.last_unlock = Some(Instant::now());
    next.persist()?;
    *st = next;
    Ok(true)
}

#[tauri::command]
fn lock_vault_cmd(state: State<'_, DesktopVaultState>) {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.vault_key = None;
    st.last_unlock = None;
}

#[tauri::command]
fn change_master_password(
    mut current_master_password: String,
    mut new_master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<bool, String> {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let salt_b64 = st.salt_b64.as_ref().ok_or("vault not initialized")?;
    let wrapped = st
        .wrapped_vault_key
        .as_ref()
        .ok_or("vault not initialized")?;
    let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;

    let current_bundle = derive_key_bundle(current_master_password.as_bytes(), &salt, st.kdf_params);
    current_master_password.zeroize();
    let current_bundle = current_bundle.map_err(|e| e.to_string())?;
    let vk = VaultKey::unwrap(wrapped, &current_bundle.master_encryption_key)
        .map_err(|_| "invalid current master password".to_string())?;

    let new_salt = generate_salt();
    let params = KdfParams::desktop_default();
    let new_bundle = derive_key_bundle(new_master_password.as_bytes(), &new_salt, params);
    new_master_password.zeroize();
    let new_bundle = new_bundle.map_err(|e| e.to_string())?;
    let new_wrapped = vk
        .wrap(&new_bundle.master_encryption_key)
        .map_err(|e| e.to_string())?;

    let mut next = st.clone();
    next.salt_b64 = Some(B64.encode(new_salt));
    next.kdf_params = params;
    next.wrapped_vault_key = Some(new_wrapped);
    next.vault_key = Some(vk);
    next.last_unlock = Some(Instant::now());
    next.persist()?;
    *st = next;
    Ok(true)
}

#[tauri::command]
fn reset_vault(state: State<'_, DesktopVaultState>) -> Result<(), String> {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let path = st.check_storage()?;
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    st.salt_b64 = None;
    st.wrapped_vault_key = None;
    st.recovery_wrapped_vault_key = None;
    st.vault_key = None;
    st.last_unlock = None;
    st.encrypted_items.clear();
    Ok(())
}

#[tauri::command]
fn list_items(state: State<'_, DesktopVaultState>) -> Result<Vec<VaultItem>, String> {
    let st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let mut out = Vec::new();
    for enc in &st.encrypted_items {
        if !enc.deleted {
            out.push(enc.decrypt(vk).map_err(|error| format!("Vault item {}: {error}", enc.id))?);
        }
    }
    Ok(out)
}

#[tauri::command]
fn add_login_item(
    title: String,
    username: String,
    password: String,
    url: String,
    folder: Option<String>,
    tags: Vec<String>,
    totp_secret: Option<String>,
    custom_fields: Option<String>,
    state: State<'_, DesktopVaultState>,
) -> Result<VaultItem, String> {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let mut item = VaultItem::new_login(
        title,
        LoginData {
            username,
            password,
            urls: if url.is_empty() { vec![] } else { vec![url] },
            totp_secret,
            notes: None,
        },
    );
    item.folder = folder;
    item.tags = tags;
    item.custom_fields = custom_fields;
    let enc = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
    let mut next = st.clone();
    next.encrypted_items.push(enc);
    next.persist()?;
    *st = next;
    Ok(item)
}

#[tauri::command]
fn update_login_item(
    id: String,
    title: String,
    username: String,
    password: String,
    url: String,
    folder: Option<String>,
    tags: Vec<String>,
    totp_secret: Option<String>,
    custom_fields: Option<String>,
    state: State<'_, DesktopVaultState>,
) -> Result<VaultItem, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let pos = st
        .encrypted_items
        .iter()
        .position(|i| i.id == uuid)
        .ok_or("item not found")?;

    let mut item = st.encrypted_items[pos]
        .decrypt(vk)
        .map_err(|e| e.to_string())?;
    item.title = title;
    item.folder = folder;
    item.tags = tags;
    item.revision += 1;
    item.updated_at = Utc::now();
    let VaultItemPayload::Login(login) = &mut item.payload else {
        return Err("item is not a login".into());
    };
    if login.password != password {
        item.password_history.insert(0, PasswordHistoryEntry {
            pw: std::mem::replace(&mut login.password, password),
            at: item.updated_at.to_rfc3339(),
        });
        item.password_history.truncate(10);
    }
    login.username = username;
    login.totp_secret = totp_secret;
    if url.is_empty() {
        if !login.urls.is_empty() {
            login.urls.remove(0);
        }
    } else if let Some(primary) = login.urls.first_mut() {
        *primary = url;
    } else {
        login.urls.push(url);
    }
    item.custom_fields = custom_fields;
    let mut next = st.clone();
    next.encrypted_items[pos] = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
    next.persist()?;
    *st = next;
    Ok(item)
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct LegacyStorage {
    history: Option<String>,
    fields: Option<String>,
    trash: Option<String>,
}

#[tauri::command]
fn migrate_legacy_storage(
    legacy: LegacyStorage,
    state: State<'_, DesktopVaultState>,
) -> Result<(), String> {
    migrate_legacy(&mut state.inner.lock().unwrap_or_else(|e| e.into_inner()), legacy)
}

fn migrate_legacy(st: &mut VaultMemory, legacy: LegacyStorage) -> Result<(), String> {
    let key = st.vault_key.as_ref().ok_or("vault is locked")?;
    let mut next = st.clone();
    let mut changed = false;

    let mut history = legacy.history.as_deref()
        .and_then(|raw| serde_json::from_str::<HashMap<Uuid, Vec<PasswordHistoryEntry>>>(raw).ok());
    let mut fields = legacy.fields.as_deref()
        .and_then(|raw| serde_json::from_str::<HashMap<Uuid, String>>(raw).ok());
    let mut trash = legacy.trash.as_deref()
        .and_then(|raw| serde_json::from_str::<Vec<serde_json::Value>>(raw).ok());

    for encrypted in &mut next.encrypted_items {
        let id = encrypted.id;
        if let Some(entries) = &mut trash {
            entries.retain(|entry| entry["item"]["id"].as_str()
                .and_then(|value| Uuid::parse_str(value).ok()) != Some(id));
        }
        let old_history = history.as_mut().and_then(|values| values.remove(&id));
        let old_fields = fields.as_mut().and_then(|values| values.remove(&id));
        if old_history.is_none() && old_fields.is_none() {
            continue;
        }
        let mut item = encrypted.decrypt(key).map_err(|error| error.to_string())?;
        let mut item_changed = false;
        if let Some(entries) = old_history {
            let mut remaining = Vec::new();
            for entry in entries {
                if item.password_history.contains(&entry) {
                    continue;
                }
                if item.password_history.len() < 10 {
                    item.password_history.push(entry);
                    item_changed = true;
                } else {
                    remaining.push(entry);
                }
            }
            if !remaining.is_empty() {
                if let Some(history) = &mut history {
                    history.insert(id, remaining);
                }
            }
        }
        if let Some(old_fields) = old_fields {
            match &item.custom_fields {
                None => {
                    item.custom_fields = Some(old_fields);
                    item_changed = true;
                }
                Some(current) if current != &old_fields => {
                    if let Some(fields) = &mut fields {
                        fields.insert(id, old_fields);
                    }
                }
                Some(_) => {}
            }
        }
        if item_changed {
            item.revision += 1;
            if !item.deleted {
                item.updated_at = Utc::now();
            }
            *encrypted = EncryptedItem::encrypt(&item, key).map_err(|error| error.to_string())?;
            changed = true;
        }
    }

    // Keep entries without a matching item recoverable, including data from older vault profiles.
    for (title, raw, has_remainder, remainder) in [
        ("Histórico", legacy.history.as_deref(), history.as_ref().is_none_or(|v| !v.is_empty()),
            history.as_ref().map(serde_json::to_string).transpose()),
        ("Campos personalizados", legacy.fields.as_deref(), fields.as_ref().is_none_or(|v| !v.is_empty()),
            fields.as_ref().map(serde_json::to_string).transpose()),
        ("Lixeira", legacy.trash.as_deref(), trash.as_ref().is_none_or(|v| !v.is_empty()),
            trash.as_ref().map(serde_json::to_string).transpose()),
    ] {
        let Some(raw) = raw.filter(|_| has_remainder) else { continue };
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts a 32-byte key");
        mac.update(b"pangolin:legacy-storage:");
        mac.update(title.as_bytes());
        mac.update(b":");
        mac.update(raw.as_bytes());
        let digest = mac.finalize().into_bytes();
        let id = Uuid::from_bytes(digest[..16].try_into().expect("SHA-256 has 32 bytes"));
        if next.encrypted_items.iter().any(|item| item.id == id) {
            continue;
        }
        let content = remainder.map_err(|error| error.to_string())?.unwrap_or_else(|| raw.to_owned());
        let mut note = VaultItem::new_secure_note(
            format!("Recuperação de dados antigos: {title}"),
            SecureNoteData { content },
        );
        note.id = id;
        next.encrypted_items.push(EncryptedItem::encrypt(&note, key).map_err(|error| error.to_string())?);
        changed = true;
    }

    if changed {
        next.persist()?;
        *st = next;
    }
    Ok(())
}

#[derive(Serialize)]
struct TrashItem {
    id: Uuid,
    title: String,
    deleted_at: chrono::DateTime<Utc>,
}

#[tauri::command]
fn list_trash(state: State<'_, DesktopVaultState>) -> Result<Vec<TrashItem>, String> {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.vault_key.as_ref().ok_or("vault is locked")?;
    let cutoff = Utc::now() - Duration::days(30);
    if st.encrypted_items.iter().any(|item| item.deleted && item.updated_at < cutoff) {
        let mut next = st.clone();
        next.encrypted_items.retain(|item| !item.deleted || item.updated_at >= cutoff);
        next.persist()?;
        *st = next;
    }
    let key = st.vault_key.as_ref().ok_or("vault is locked")?;
    let mut trash = st.encrypted_items.iter().filter(|item| item.deleted)
        .map(|encrypted| {
            let item = encrypted.decrypt(key).map_err(|e| e.to_string())?;
            Ok(TrashItem { id: item.id, title: item.title, deleted_at: item.updated_at })
        })
        .collect::<Result<Vec<_>, String>>()?;
    trash.sort_by_key(|entry| std::cmp::Reverse(entry.deleted_at));
    Ok(trash)
}

fn set_item_deleted(st: &mut VaultMemory, id: &str, deleted: bool) -> Result<VaultItem, String> {
    let id = Uuid::parse_str(id).map_err(|e| e.to_string())?;
    let key = st.vault_key.as_ref().ok_or("vault is locked")?;
    let position = st.encrypted_items.iter().position(|item| item.id == id).ok_or("item not found")?;
    let mut item = st.encrypted_items[position].decrypt(key).map_err(|e| e.to_string())?;
    if item.deleted == deleted {
        return Ok(item);
    }
    if !deleted && item.updated_at < Utc::now() - Duration::days(30) {
        return Err("trash item has expired".into());
    }
    item.deleted = deleted;
    item.revision += 1;
    item.updated_at = Utc::now();
    let mut next = st.clone();
    next.encrypted_items[position] = EncryptedItem::encrypt(&item, key).map_err(|e| e.to_string())?;
    next.persist()?;
    *st = next;
    Ok(item)
}

#[tauri::command]
fn delete_item(id: String, state: State<'_, DesktopVaultState>) -> Result<TrashItem, String> {
    let item = set_item_deleted(&mut state.inner.lock().unwrap_or_else(|e| e.into_inner()), &id, true)?;
    Ok(TrashItem { id: item.id, title: item.title, deleted_at: item.updated_at })
}

#[tauri::command]
fn restore_item(id: String, state: State<'_, DesktopVaultState>) -> Result<VaultItem, String> {
    set_item_deleted(&mut state.inner.lock().unwrap_or_else(|e| e.into_inner()), &id, false)
}

#[tauri::command]
fn empty_trash(state: State<'_, DesktopVaultState>) -> Result<(), String> {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.vault_key.as_ref().ok_or("vault is locked")?;
    let mut next = st.clone();
    next.encrypted_items.retain(|item| !item.deleted);
    next.persist()?;
    *st = next;
    Ok(())
}

#[tauri::command]
fn audit_vault(state: State<'_, DesktopVaultState>) -> Result<AuditReport, String> {
    let st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let items: Vec<VaultItem> = st
        .encrypted_items
        .iter()
        .filter(|e| !e.deleted)
        .filter_map(|e| e.decrypt(vk).ok())
        .collect();
    Ok(audit_vault_items(&items))
}

#[tauri::command]
fn export_encrypted_vault(
    state: State<'_, DesktopVaultState>,
) -> Result<VaultExportBundle, String> {
    let st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let salt_b64 = st.salt_b64.clone().ok_or("vault not initialized")?;
    let wrapped_vault_key = st
        .wrapped_vault_key
        .clone()
        .ok_or("vault not initialized")?;
    Ok(VaultExportBundle {
        format_version: 1,
        exported_at: Utc::now(),
        salt_b64,
        kdf_params: st.kdf_params,
        wrapped_vault_key,
        items: st.encrypted_items.clone(),
    })
}

#[tauri::command]
fn import_csv_cmd(csv: String, state: State<'_, DesktopVaultState>) -> Result<usize, String> {
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.clone().ok_or("vault is locked")?;
    let imported = vault_core::advanced::import_csv_logins(&csv).map_err(|e| e.to_string())?;
    let count = imported.len();
    let encrypted = imported.iter()
        .map(|item| EncryptedItem::encrypt(item, &vk))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut next = st.clone();
    next.encrypted_items.extend(encrypted);
    next.persist()?;
    *st = next;
    Ok(count)
}

#[tauri::command]
fn import_encrypted_backup_cmd(
    bundle_json: String,
    backup_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<usize, String> {
    let bundle: VaultExportBundle =
        serde_json::from_str(&bundle_json).map_err(|e| format!("invalid backup JSON: {e}"))?;
    let incoming = vault_core::importers::decrypt_export_bundle(&bundle, &backup_password)
        .map_err(|e| format!("failed to decrypt backup: {e}"))?;
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.clone().ok_or("vault is locked")?;
    let existing_ids: std::collections::HashSet<Uuid> =
        st.encrypted_items.iter().map(|i| i.id).collect();
    let mut encrypted = Vec::new();
    for item in incoming {
        if existing_ids.contains(&item.id) {
            continue;
        }
        encrypted.push(EncryptedItem::encrypt(&item, &vk).map_err(|e| e.to_string())?);
    }
    let count = encrypted.len();
    let mut next = st.clone();
    next.encrypted_items.extend(encrypted);
    next.persist()?;
    *st = next;
    Ok(count)
}

#[tauri::command]
fn import_external_vault_cmd(
    format: String,
    content: String,
    state: State<'_, DesktopVaultState>,
) -> Result<usize, String> {
    let imported = match format.to_lowercase().as_str() {
        "bitwarden" => vault_core::importers::import_bitwarden_json(&content),
        "keepass" => vault_core::importers::import_keepass_csv(&content),
        "1password" => vault_core::importers::import_1password_csv(&content),
        other => return Err(format!("unsupported import format: {other}")),
    }
    .map_err(|e| e.to_string())?;
    let mut st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.clone().ok_or("vault is locked")?;
    let count = imported.len();
    let encrypted = imported
        .iter()
        .map(|item| EncryptedItem::encrypt(item, &vk))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut next = st.clone();
    next.encrypted_items.extend(encrypted);
    next.persist()?;
    *st = next;
    Ok(count)
}

#[tauri::command]
fn export_csv_cmd(state: State<'_, DesktopVaultState>) -> Result<String, String> {
    let st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let items: Vec<VaultItem> = st
        .encrypted_items
        .iter()
        .filter(|e| !e.deleted)
        .filter_map(|e| e.decrypt(vk).ok())
        .collect();
    vault_core::advanced::export_csv_logins(&items).map_err(|e| e.to_string())
}

#[tauri::command]
fn vault_health_score_cmd(
    state: State<'_, DesktopVaultState>,
) -> Result<vault_core::advanced::VaultHealthScore, String> {
    let st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let items: Vec<VaultItem> = st
        .encrypted_items
        .iter()
        .filter(|e| !e.deleted)
        .filter_map(|e| e.decrypt(vk).ok())
        .collect();
    Ok(vault_core::advanced::compute_vault_health_score(&items))
}

fn create_rotated_backup_file(src: &std::path::Path, max_backups: usize) -> Result<PathBuf, String> {
    if !src.exists() {
        return Err("vault file not found".into());
    }
    let backup_dir = src
        .parent()
        .ok_or("invalid path")?
        .join("backups");
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let ts = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let dst = backup_dir.join(format!("vault-{ts}.pangolin.json"));
    fs::copy(src, &dst).map_err(|e| e.to_string())?;

    let keep = max_backups.max(1);
    let mut entries: Vec<PathBuf> = fs::read_dir(&backup_dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .collect();
    entries.sort();
    while entries.len() > keep {
        if let Some(oldest) = entries.first().cloned() {
            let _ = fs::remove_file(oldest);
            entries.remove(0);
        }
    }
    Ok(dst)
}

#[tauri::command]
fn create_rotated_backup(
    max_backups: Option<usize>,
    state: State<'_, DesktopVaultState>,
) -> Result<String, String> {
    let st = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let src = st.storage_path.as_ref().ok_or("no storage path")?;
    let dst = create_rotated_backup_file(src, max_backups.unwrap_or(5))?;
    Ok(dst.to_string_lossy().to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init());

    builder
        .setup(|app| {
            let path = app.path().app_data_dir()
                .map(|directory| directory.join("vault.pangolin.json"))
                .map_err(|error| format!("Vault directory is unavailable: {error}"));
            #[cfg(target_os = "android")]
            let vault = android::open_vault(path);
            #[cfg(not(target_os = "android"))]
            let vault = DesktopVaultState::open(path);
            app.manage(vault);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            create_vault,
            unlock_vault,
            unlock_with_recovery_key,
            change_master_password,
            reset_vault,
            lock_vault_cmd,
            list_items,
            add_login_item,
            update_login_item,
            delete_item,
            list_trash,
            migrate_legacy_storage,
            restore_item,
            empty_trash,
            tools::generate_password_cmd,
            tools::generate_passphrase_cmd,
            tools::compute_totp_cmd,
            audit_vault,
            export_encrypted_vault,
            import_csv_cmd,
            import_encrypted_backup_cmd,
            import_external_vault_cmd,
            export_csv_cmd,
            vault_health_score_cmd,
            create_rotated_backup,
            tools::toggle_content_protection,
            tools::platform_capabilities,
            mobile_bridge::mobile_security_config,
            tools::shamir_split_cmd,
            tools::shamir_combine_cmd,
            native_os::native_biometric_prompt,
            native_os::native_yubikey_challenge,
            native_os::native_autotype_text,
            tools::open_devtools
        ])
        .run(tauri::generate_context!())
        .expect("error while running Pangolin desktop");
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_vault_blocks_initialization_without_replacing_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pangolin.json");
        let original = b"{ incomplete vault";
        fs::write(&path, original).unwrap();

        let state = DesktopVaultState::default();
        let mut vault = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        vault.storage_error = vault.load_from_disk(path.clone()).err();
        assert!(vault.check_storage().unwrap_err().contains("could not be decoded"));

        // Even another process that discovered an empty location cannot replace the file.
        vault.storage_error = None;
        let salt = generate_salt();
        let kdf = KdfParams::test_fast();
        let keys = derive_key_bundle(b"fixture", &salt, kdf).unwrap();
        vault.salt_b64 = Some(B64.encode(salt));
        vault.kdf_params = kdf;
        vault.wrapped_vault_key = Some(VaultKey::generate().wrap(&keys.master_encryption_key).unwrap());
        assert!(vault.write_to_disk(true).is_err());
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    fn legacy_credentials_are_encrypted_and_migration_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pangolin.json");
        let state = DesktopVaultState::open(Ok(path.clone()));
        let mut vault = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = VaultKey::generate();
        let salt = generate_salt();
        let kdf = KdfParams::test_fast();
        let keys = derive_key_bundle(b"fixture", &salt, kdf).unwrap();
        let login = VaultItem::new_login("fixture", LoginData {
            username: "demo".into(),
            password: "current-credential-fixture".into(),
            urls: vec!["https://example.com".into()],
            totp_secret: None,
            notes: None,
        });
        vault.salt_b64 = Some(B64.encode(salt));
        vault.kdf_params = kdf;
        vault.wrapped_vault_key = Some(key.wrap(&keys.master_encryption_key).unwrap());
        vault.encrypted_items.push(EncryptedItem::encrypt(&login, &key).unwrap());
        vault.vault_key = Some(key.clone());
        vault.persist().unwrap();

        let legacy = || LegacyStorage {
            history: Some(serde_json::json!({
                login.id.to_string(): [{"pw": "previous-credential-fixture", "at": "2025-01-01"}]
            }).to_string()),
            fields: Some(serde_json::json!({
                login.id.to_string(): "private-field-fixture",
                Uuid::nil().to_string(): "orphan-field-fixture"
            }).to_string()),
            trash: None,
        };
        migrate_legacy(&mut vault, legacy()).unwrap();
        let after_first = fs::read_to_string(&path).unwrap();
        migrate_legacy(&mut vault, legacy()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), after_first);
        for secret in ["current-credential-fixture", "previous-credential-fixture", "private-field-fixture", "orphan-field-fixture"] {
            assert!(!after_first.contains(secret));
        }

        let old = vault.encrypted_items[0].decrypt(&key).unwrap();
        assert_eq!(old.password_history[0].pw, "previous-credential-fixture");
        assert_eq!(old.custom_fields.as_deref(), Some("private-field-fixture"));
        assert_eq!(vault.encrypted_items.len(), 2);
        let first = set_item_deleted(&mut vault, &login.id.to_string(), true).unwrap();
        assert!(first.deleted);
        let restored = set_item_deleted(&mut vault, &login.id.to_string(), false).unwrap();
        assert_eq!(restored.id, login.id);
        assert_eq!(restored.payload, login.payload);
        assert!(!restored.deleted);
    }

    #[test]
    fn end_to_end_recovery_key_and_encrypted_backup_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pangolin.json");
        let kdf = KdfParams::test_fast();
        let salt = generate_salt();
        let orig_keys = derive_key_bundle(b"OriginalMaster#2026", &salt, kdf).unwrap();
        let vault_key = VaultKey::generate();
        let recovery_key = RecoveryKey::generate();
        let recovery_display = recovery_key.to_formatted();

        let wrapped_master = vault_key.wrap(&orig_keys.master_encryption_key).unwrap();
        let wrapped_recovery = vault_key.wrap_with_recovery_key(&recovery_key).unwrap();

        let item_bank = VaultItem::new_login(
            "Banco Principal",
            LoginData {
                username: "emilio@example.com".into(),
                password: "BankSecret!9988".into(),
                urls: vec!["https://banco.example.com".into()],
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
                notes: Some("Conta corrente".into()),
            },
        );
        let item_email = VaultItem::new_login(
            "Email Pessoal",
            LoginData {
                username: "emilio@mail.example".into(),
                password: "MailSecret!7766".into(),
                urls: vec!["https://mail.example".into()],
                totp_secret: None,
                notes: None,
            },
        );

        let enc_items = vec![
            EncryptedItem::encrypt(&item_bank, &vault_key).unwrap(),
            EncryptedItem::encrypt(&item_email, &vault_key).unwrap(),
        ];

        // 1. Persist initial vault to disk
        {
            let state = DesktopVaultState::open(Ok(path.clone()));
            let mut vault = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            vault.salt_b64 = Some(B64.encode(salt));
            vault.kdf_params = kdf;
            vault.wrapped_vault_key = Some(wrapped_master.clone());
            vault.recovery_wrapped_vault_key = Some(wrapped_recovery.clone());
            vault.encrypted_items = enc_items.clone();
            vault.vault_key = Some(vault_key.clone());
            vault.persist().unwrap();
        }

        // 2. Export encrypted JSON backup and verify zero plaintext leakage
        let bundle = VaultExportBundle {
            format_version: 1,
            exported_at: Utc::now(),
            salt_b64: B64.encode(salt),
            kdf_params: kdf,
            wrapped_vault_key: wrapped_master,
            items: enc_items,
        };
        let exported_json = serde_json::to_string_pretty(&bundle).unwrap();
        for secret in ["BankSecret!9988", "MailSecret!7766", "JBSWY3DPEHPK3PXP"] {
            assert!(!exported_json.contains(secret));
        }

        // 3. Simulate total wipe and restore from encrypted backup JSON
        let parsed_bundle: VaultExportBundle = serde_json::from_str(&exported_json).unwrap();
        let restored_salt = B64.decode(&parsed_bundle.salt_b64).unwrap();
        let restored_keys =
            derive_key_bundle(b"OriginalMaster#2026", &restored_salt, parsed_bundle.kdf_params)
                .unwrap();
        let restored_vk = VaultKey::unwrap(
            &parsed_bundle.wrapped_vault_key,
            &restored_keys.master_encryption_key,
        )
        .unwrap();
        let restored_items: Vec<VaultItem> = parsed_bundle
            .items
            .iter()
            .map(|e| e.decrypt(&restored_vk).unwrap())
            .collect();
        assert_eq!(restored_items.len(), 2);
        assert_eq!(restored_items[0].payload, item_bank.payload);
        assert_eq!(restored_items[1].payload, item_email.payload);

        // 4. Simulate forgotten master password: recover using 256-bit Recovery Key and set new master password
        let parsed_recovery = RecoveryKey::from_formatted(&recovery_display).unwrap();
        let recovered_vk =
            VaultKey::unwrap_with_recovery_key(&wrapped_recovery, &parsed_recovery).unwrap();
        let new_salt = generate_salt();
        let new_keys = derive_key_bundle(b"RecoveredMaster#2026", &new_salt, kdf).unwrap();
        let new_wrapped = recovered_vk.wrap(&new_keys.master_encryption_key).unwrap();

        {
            let state = DesktopVaultState::open(Ok(path.clone()));
            let mut vault = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            vault.salt_b64 = Some(B64.encode(new_salt));
            vault.wrapped_vault_key = Some(new_wrapped);
            vault.persist().unwrap();
        }

        // 5. Reload from disk in a brand-new state: old password fails, new password unlocks everything
        let fresh_state = DesktopVaultState::open(Ok(path));
        let fresh_vault = fresh_state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let disk_salt = B64.decode(fresh_vault.salt_b64.as_ref().unwrap()).unwrap();
        let wrong_keys =
            derive_key_bundle(b"OriginalMaster#2026", &disk_salt, fresh_vault.kdf_params).unwrap();
        assert!(VaultKey::unwrap(
            fresh_vault.wrapped_vault_key.as_ref().unwrap(),
            &wrong_keys.master_encryption_key,
        )
        .is_err());

        let ok_keys =
            derive_key_bundle(b"RecoveredMaster#2026", &disk_salt, fresh_vault.kdf_params).unwrap();
        let final_vk = VaultKey::unwrap(
            fresh_vault.wrapped_vault_key.as_ref().unwrap(),
            &ok_keys.master_encryption_key,
        )
        .unwrap();
        let final_items: Vec<VaultItem> = fresh_vault
            .encrypted_items
            .iter()
            .map(|e| e.decrypt(&final_vk).unwrap())
            .collect();
        assert_eq!(final_items.len(), 2);
        assert_eq!(final_items[0].payload, item_bank.payload);
        assert_eq!(final_items[1].payload, item_email.payload);
    }

    #[test]
    fn pre_update_rotated_backup_creates_and_prunes_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.pangolin.json");
        let payload = br#"{"format_version":1,"items":[]}"#;
        fs::write(&vault_path, payload).unwrap();

        let mut last_backup = PathBuf::new();
        for _ in 0..5 {
            last_backup = create_rotated_backup_file(&vault_path, 3).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        assert_eq!(fs::read(&last_backup).unwrap(), payload);
        let backups: Vec<_> = fs::read_dir(dir.path().join("backups"))
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(backups.len(), 3);
    }
}

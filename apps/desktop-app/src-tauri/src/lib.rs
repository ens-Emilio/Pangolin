use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use tauri::{State, WebviewWindow, Manager};
use uuid::Uuid;
use vault_core::{
    audit_vault_items, compute_totp, derive_key_bundle, generate_passphrase, generate_password,
    generate_salt, AuditReport, EncryptedItem, KdfParams, LoginData, PasswordOptions,
    TotpAlgorithm, TotpConfig, VaultExportBundle, VaultItem, VaultKey, WrappedVaultKey,
};
use zeroize::Zeroize;

pub struct DesktopVaultState {
    inner: Mutex<VaultMemory>,
}

struct VaultMemory {
    salt_b64: Option<String>,
    kdf_params: KdfParams,
    wrapped_vault_key: Option<WrappedVaultKey>,
    vault_key: Option<VaultKey>,
    encrypted_items: Vec<EncryptedItem>,
}

impl Default for DesktopVaultState {
    fn default() -> Self {
        Self {
            inner: Mutex::new(VaultMemory {
                salt_b64: None,
                kdf_params: KdfParams::desktop_default(),
                wrapped_vault_key: None,
                vault_key: None,
                encrypted_items: Vec::new(),
            }),
        }
    }
}

#[tauri::command]
fn create_vault(
    mut master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<String, String> {
    let salt = generate_salt();
    let params = KdfParams::desktop_default();
    let bundle = derive_key_bundle(master_password.as_bytes(), &salt, params);
    master_password.zeroize();
    let bundle = bundle.map_err(|e| e.to_string())?;

    let vk = VaultKey::generate();
    let wrapped = vk.wrap(&bundle.master_encryption_key).map_err(|e| e.to_string())?;

    let mut st = state.inner.lock().unwrap();
    let salt_b64 = B64.encode(salt);
    st.salt_b64 = Some(salt_b64.clone());
    st.kdf_params = params;
    st.wrapped_vault_key = Some(wrapped);
    st.vault_key = Some(vk);
    st.encrypted_items.clear();
    Ok(salt_b64)
}

#[tauri::command]
fn unlock_vault(
    mut master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<bool, String> {
    let mut st = state.inner.lock().unwrap();
    let salt_b64 = st.salt_b64.as_ref().ok_or("vault not initialized")?;
    let wrapped = st.wrapped_vault_key.as_ref().ok_or("vault not initialized")?;
    let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;

    let bundle = derive_key_bundle(master_password.as_bytes(), &salt, st.kdf_params);
    master_password.zeroize();
    let bundle = bundle.map_err(|e| e.to_string())?;
    let vk = VaultKey::unwrap(wrapped, &bundle.master_encryption_key).map_err(|e| e.to_string())?;
    st.vault_key = Some(vk);
    Ok(true)
}

#[tauri::command]
fn lock_vault_cmd(state: State<'_, DesktopVaultState>) {
    let mut st = state.inner.lock().unwrap();
    st.vault_key = None;
}

#[tauri::command]
fn list_items(state: State<'_, DesktopVaultState>) -> Result<Vec<VaultItem>, String> {
    let st = state.inner.lock().unwrap();
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let mut out = Vec::new();
    for enc in &st.encrypted_items {
        if !enc.deleted {
            if let Ok(item) = enc.decrypt(vk) {
                out.push(item);
            }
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
    state: State<'_, DesktopVaultState>,
) -> Result<VaultItem, String> {
    let mut st = state.inner.lock().unwrap();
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
    let enc = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
    st.encrypted_items.push(enc);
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
    state: State<'_, DesktopVaultState>,
) -> Result<VaultItem, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut st = state.inner.lock().unwrap();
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
    item.payload = vault_core::VaultItemPayload::Login(LoginData {
        username,
        password,
        urls: if url.is_empty() { vec![] } else { vec![url] },
        totp_secret,
        notes: None,
    });
    st.encrypted_items[pos] = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
    Ok(item)
}

#[tauri::command]
fn delete_item(id: String, state: State<'_, DesktopVaultState>) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut st = state.inner.lock().unwrap();
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    if let Some(pos) = st.encrypted_items.iter().position(|i| i.id == uuid) {
        let mut item = st.encrypted_items[pos].decrypt(vk).map_err(|e| e.to_string())?;
        item.deleted = true;
        item.revision += 1;
        item.updated_at = Utc::now();
        st.encrypted_items[pos] = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn generate_password_cmd(options: PasswordOptions) -> Result<String, String> {
    generate_password(&options).map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_passphrase_cmd(word_count: usize, separator: String) -> Result<String, String> {
    generate_passphrase(word_count, &separator).map_err(|e| e.to_string())
}

#[tauri::command]
fn compute_totp_cmd(secret_base32: String) -> Result<String, String> {
    let now = Utc::now().timestamp() as u64;
    compute_totp(
        &TotpConfig {
            secret_base32,
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        },
        now,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn audit_vault(state: State<'_, DesktopVaultState>) -> Result<AuditReport, String> {
    let st = state.inner.lock().unwrap();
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
fn export_encrypted_vault(state: State<'_, DesktopVaultState>) -> Result<VaultExportBundle, String> {
    let st = state.inner.lock().unwrap();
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
fn open_devtools(window: WebviewWindow) {
    window.open_devtools();
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(DesktopVaultState::default())
        .setup(|app| {
            // Auto-open devtools on startup in debug builds
            #[cfg(debug_assertions)]
            {
                if let Some(window) = app.get_webview_window("main") {
                    window.open_devtools();
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            create_vault,
            unlock_vault,
            lock_vault_cmd,
            list_items,
            add_login_item,
            update_login_item,
            delete_item,
            generate_password_cmd,
            generate_passphrase_cmd,
            compute_totp_cmd,
            audit_vault,
            export_encrypted_vault,
            open_devtools
        ])
        .run(tauri::generate_context!())
        .expect("error while running Pangolin desktop");
}

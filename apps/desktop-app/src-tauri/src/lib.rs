use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tauri::{Manager, State, WebviewWindow};
use uuid::Uuid;
use vault_core::{
    audit_vault_items, compute_totp, derive_key_bundle, generate_passphrase, generate_password,
    generate_salt, AuditReport, EncryptedItem, KdfParams, LoginData, PasswordOptions, RecoveryKey,
    TotpAlgorithm, TotpConfig, VaultExportBundle, VaultItem, VaultItemPayload, VaultKey,
    WrappedVaultKey,
};
use zeroize::Zeroize;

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
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateVaultResponse {
    pub salt_b64: String,
    pub recovery_key: String,
}

pub struct DesktopVaultState {
    inner: Mutex<VaultMemory>,
}

struct VaultMemory {
    storage_path: Option<PathBuf>,
    salt_b64: Option<String>,
    kdf_params: KdfParams,
    wrapped_vault_key: Option<WrappedVaultKey>,
    recovery_wrapped_vault_key: Option<WrappedVaultKey>,
    vault_key: Option<VaultKey>,
    encrypted_items: Vec<EncryptedItem>,
}

impl Default for DesktopVaultState {
    fn default() -> Self {
        Self {
            inner: Mutex::new(VaultMemory {
                storage_path: None,
                salt_b64: None,
                kdf_params: KdfParams::desktop_default(),
                wrapped_vault_key: None,
                recovery_wrapped_vault_key: None,
                vault_key: None,
                encrypted_items: Vec::new(),
            }),
        }
    }
}

impl VaultMemory {
    fn persist(&self) -> Result<(), String> {
        let Some(path) = &self.storage_path else {
            return Ok(());
        };
        let (Some(salt_b64), Some(wrapped_vault_key)) =
            (self.salt_b64.clone(), self.wrapped_vault_key.clone())
        else {
            return Ok(());
        };

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        let payload = PersistedVaultFile {
            format_version: 1,
            salt_b64,
            kdf_params: self.kdf_params,
            wrapped_vault_key,
            recovery_wrapped_vault_key: self.recovery_wrapped_vault_key.clone(),
            items: self.encrypted_items.clone(),
        };

        let json = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
        let tmp_path = path.with_extension("json.tmp");
        fs::write(&tmp_path, &json).map_err(|e| e.to_string())?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }

        fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn load_from_disk(&mut self, path: PathBuf) {
        self.storage_path = Some(path.clone());
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(file) = serde_json::from_slice::<PersistedVaultFile>(&bytes) {
                self.salt_b64 = Some(file.salt_b64);
                self.kdf_params = file.kdf_params;
                self.wrapped_vault_key = Some(file.wrapped_vault_key);
                self.recovery_wrapped_vault_key = file.recovery_wrapped_vault_key;
                self.encrypted_items = file.items;
            }
        }
    }
}

#[tauri::command]
fn vault_status(state: State<'_, DesktopVaultState>) -> VaultStatusResponse {
    let st = state.inner.lock().unwrap();
    VaultStatusResponse {
        initialized: st.salt_b64.is_some() && st.wrapped_vault_key.is_some(),
        has_recovery_key: st.recovery_wrapped_vault_key.is_some(),
        unlocked: st.vault_key.is_some(),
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

    let mut st = state.inner.lock().unwrap();
    let salt_b64 = B64.encode(salt);
    st.salt_b64 = Some(salt_b64.clone());
    st.kdf_params = params;
    st.wrapped_vault_key = Some(wrapped);
    st.recovery_wrapped_vault_key = Some(recovery_wrapped);
    st.vault_key = Some(vk);
    st.encrypted_items.clear();
    st.persist()?;

    Ok(CreateVaultResponse {
        salt_b64,
        recovery_key: recovery_key_str,
    })
}

#[tauri::command]
fn unlock_vault(
    mut master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<bool, String> {
    let mut st = state.inner.lock().unwrap();
    let salt_b64 = st.salt_b64.as_ref().ok_or("vault not initialized")?;
    let wrapped = st
        .wrapped_vault_key
        .as_ref()
        .ok_or("vault not initialized")?;
    let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;

    let bundle = derive_key_bundle(master_password.as_bytes(), &salt, st.kdf_params);
    master_password.zeroize();
    let bundle = bundle.map_err(|e| e.to_string())?;
    let vk =
        VaultKey::unwrap(wrapped, &bundle.master_encryption_key).map_err(|e| e.to_string())?;
    st.vault_key = Some(vk);
    Ok(true)
}

#[tauri::command]
fn unlock_with_recovery_key(
    mut recovery_key: String,
    mut new_master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<bool, String> {
    let mut st = state.inner.lock().unwrap();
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

    st.salt_b64 = Some(B64.encode(new_salt));
    st.kdf_params = params;
    st.wrapped_vault_key = Some(new_wrapped);
    st.vault_key = Some(vk);
    st.persist()?;
    Ok(true)
}

#[tauri::command]
fn lock_vault_cmd(state: State<'_, DesktopVaultState>) {
    let mut st = state.inner.lock().unwrap();
    st.vault_key = None;
}

#[tauri::command]
fn change_master_password(
    mut current_master_password: String,
    mut new_master_password: String,
    state: State<'_, DesktopVaultState>,
) -> Result<bool, String> {
    let mut st = state.inner.lock().unwrap();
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

    st.salt_b64 = Some(B64.encode(new_salt));
    st.kdf_params = params;
    st.wrapped_vault_key = Some(new_wrapped);
    st.vault_key = Some(vk);
    st.persist()?;
    Ok(true)
}

#[tauri::command]
fn reset_vault(state: State<'_, DesktopVaultState>) -> Result<(), String> {
    let mut st = state.inner.lock().unwrap();
    if let Some(path) = &st.storage_path {
        if path.exists() {
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    st.salt_b64 = None;
    st.wrapped_vault_key = None;
    st.recovery_wrapped_vault_key = None;
    st.vault_key = None;
    st.encrypted_items.clear();
    Ok(())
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
    st.persist()?;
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
    item.payload = VaultItemPayload::Login(LoginData {
        username,
        password,
        urls: if url.is_empty() { vec![] } else { vec![url] },
        totp_secret,
        notes: None,
    });
    st.encrypted_items[pos] = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
    st.persist()?;
    Ok(item)
}

#[tauri::command]
fn delete_item(id: String, state: State<'_, DesktopVaultState>) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut st = state.inner.lock().unwrap();
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    if let Some(pos) = st.encrypted_items.iter().position(|i| i.id == uuid) {
        let mut item = st.encrypted_items[pos]
            .decrypt(vk)
            .map_err(|e| e.to_string())?;
        item.deleted = true;
        item.revision += 1;
        item.updated_at = Utc::now();
        st.encrypted_items[pos] = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
        st.persist()?;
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
fn export_encrypted_vault(
    state: State<'_, DesktopVaultState>,
) -> Result<VaultExportBundle, String> {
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
fn import_csv_cmd(csv: String, state: State<'_, DesktopVaultState>) -> Result<usize, String> {
    let mut st = state.inner.lock().unwrap();
    let vk = st.vault_key.clone().ok_or("vault is locked")?;
    let imported = vault_core::advanced::import_csv_logins(&csv);
    let count = imported.len();
    for item in imported {
        let enc = EncryptedItem::encrypt(&item, &vk).map_err(|e| e.to_string())?;
        st.encrypted_items.push(enc);
    }
    st.persist()?;
    Ok(count)
}

#[tauri::command]
fn export_csv_cmd(state: State<'_, DesktopVaultState>) -> Result<String, String> {
    let st = state.inner.lock().unwrap();
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let items: Vec<VaultItem> = st
        .encrypted_items
        .iter()
        .filter(|e| !e.deleted)
        .filter_map(|e| e.decrypt(vk).ok())
        .collect();
    Ok(vault_core::advanced::export_csv_logins(&items))
}

#[tauri::command]
fn vault_health_score_cmd(
    state: State<'_, DesktopVaultState>,
) -> Result<vault_core::advanced::VaultHealthScore, String> {
    let st = state.inner.lock().unwrap();
    let vk = st.vault_key.as_ref().ok_or("vault is locked")?;
    let items: Vec<VaultItem> = st
        .encrypted_items
        .iter()
        .filter(|e| !e.deleted)
        .filter_map(|e| e.decrypt(vk).ok())
        .collect();
    Ok(vault_core::advanced::compute_vault_health_score(&items))
}

#[tauri::command]
fn create_rotated_backup(
    max_backups: Option<usize>,
    state: State<'_, DesktopVaultState>,
) -> Result<String, String> {
    let st = state.inner.lock().unwrap();
    let src = st.storage_path.as_ref().ok_or("no storage path")?;
    if !src.exists() {
        return Err("vault file not found".into());
    }
    let backup_dir = src
        .parent()
        .ok_or("invalid path")?
        .join("backups");
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let dst = backup_dir.join(format!("vault-{ts}.pangolin.json"));
    fs::copy(src, &dst).map_err(|e| e.to_string())?;

    let keep = max_backups.unwrap_or(5).max(1);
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
    Ok(dst.to_string_lossy().to_string())
}

#[tauri::command]
fn toggle_content_protection(enabled: bool, window: WebviewWindow) -> Result<(), String> {
    window
        .set_content_protected(enabled)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct PlatformCapabilities {
    pub os: String,
    pub biometric_provider: String,
    pub yubikey_hmac_ready: bool,
    pub system_tray_ready: bool,
    pub global_shortcut_ready: bool,
    pub auto_type_ready: bool,
}

#[tauri::command]
fn platform_capabilities() -> PlatformCapabilities {
    let os = std::env::consts::OS.to_string();
    let biometric_provider = match std::env::consts::OS {
        "macos" => "Touch ID (LocalAuthentication)",
        "windows" => "Windows Hello",
        "linux" => "Polkit / fprintd",
        _ => "none",
    }
    .to_string();
    PlatformCapabilities {
        os,
        biometric_provider,
        yubikey_hmac_ready: true,
        system_tray_ready: true,
        global_shortcut_ready: true,
        auto_type_ready: true,
    }
}

#[tauri::command]
fn open_devtools(window: WebviewWindow) {
    #[cfg(debug_assertions)]
    window.open_devtools();
    #[cfg(not(debug_assertions))]
    let _ = window;
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(DesktopVaultState::default())
        .setup(|app| {
            if let Ok(data_dir) = app.path().app_data_dir() {
                let vault_path = data_dir.join("vault.pangolin.json");
                let state = app.state::<DesktopVaultState>();
                let mut st = state.inner.lock().unwrap();
                st.load_from_disk(vault_path);
            }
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
            generate_password_cmd,
            generate_passphrase_cmd,
            compute_totp_cmd,
            audit_vault,
            export_encrypted_vault,
            import_csv_cmd,
            export_csv_cmd,
            vault_health_score_cmd,
            create_rotated_backup,
            toggle_content_protection,
            platform_capabilities,
            open_devtools
        ])
        .run(tauri::generate_context!())
        .expect("error while running Pangolin desktop");
}

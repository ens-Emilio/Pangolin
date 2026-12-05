use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vault_core::advanced::{
    compute_vault_health_score, export_csv_logins, import_csv_logins, VaultHealthScore,
};
use vault_core::models::PasswordHistoryEntry;
use vault_core::{
    audit_vault_items, derive_key_bundle, generate_salt, AuditReport, EncryptedItem, KdfParams,
    RecoveryKey, VaultError, VaultExportBundle, VaultItem, VaultItemPayload, VaultKey,
    WrappedVaultKey,
};
use zeroize::{Zeroize, Zeroizing};

/// Exact 1:1 on-disk format shared with Pangolin Desktop & Android (`vault.pangolin.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedVaultFile {
    pub format_version: u8,
    pub salt_b64: String,
    pub kdf_params: KdfParams,
    pub wrapped_vault_key: WrappedVaultKey,
    #[serde(default)]
    pub recovery_wrapped_vault_key: Option<WrappedVaultKey>,
    pub items: Vec<EncryptedItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatus {
    pub path: String,
    pub initialized: bool,
    pub has_recovery_key: bool,
    pub item_count: usize,
    pub trash_count: usize,
    pub storage_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitResult {
    pub path: String,
    pub salt_b64: String,
    pub recovery_key: String,
}

pub struct VaultStore {
    pub path: PathBuf,
    storage_error: Option<String>,
    data: Option<PersistedVaultFile>,
}

impl VaultStore {
    pub fn default_path() -> Result<PathBuf, String> {
        if let Ok(custom) = std::env::var("PANGOLIN_VAULT") {
            if !custom.trim().is_empty() {
                return Ok(PathBuf::from(custom));
            }
        }
        let base = dirs::data_dir().ok_or("unable to determine user data directory")?;
        Ok(base.join("org.pangolin.vault").join("vault.pangolin.json"))
    }

    pub fn open(path: PathBuf) -> Self {
        let mut store = Self {
            path: path.clone(),
            storage_error: None,
            data: None,
        };
        match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<PersistedVaultFile>(&bytes) {
                Ok(file) => store.data = Some(file),
                Err(e) => {
                    store.storage_error = Some(format!(
                        "unreadable vault file at {}: {e}",
                        path.display()
                    ));
                }
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                store.storage_error = Some(format!(
                    "failed to read vault file at {}: {e}",
                    path.display()
                ));
            }
        }
        store
    }

    fn check_storage(&self) -> Result<(), String> {
        if let Some(err) = &self.storage_error {
            return Err(err.clone());
        }
        Ok(())
    }

    fn require_data(&self) -> Result<&PersistedVaultFile, String> {
        self.check_storage()?;
        self.data
            .as_ref()
            .ok_or_else(|| format!("vault not initialized at {}", self.path.display()))
    }

    fn persist(&self, file: &PersistedVaultFile) -> Result<(), String> {
        self.check_storage()?;
        let parent = self
            .path
            .parent()
            .ok_or_else(|| "invalid vault path".to_string())?;
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;

        let serialized = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
        let tmp_path = parent.join(format!(
            ".vault.pangolin.tmp.{}",
            Uuid::new_v4().simple()
        ));

        {
            let mut tmp = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| e.to_string())?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = tmp.set_permissions(fs::Permissions::from_mode(0o600));
            }

            tmp.write_all(&serialized).map_err(|e| e.to_string())?;
            tmp.sync_all().map_err(|e| e.to_string())?;
        }

        fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            e.to_string()
        })?;
        Ok(())
    }

    pub fn status(&self) -> VaultStatus {
        let (initialized, has_recovery_key, item_count, trash_count) = match &self.data {
            Some(f) => {
                let trash = f.items.iter().filter(|i| i.deleted).count();
                let active = f.items.len() - trash;
                (true, f.recovery_wrapped_vault_key.is_some(), active, trash)
            }
            None => (false, false, 0, 0),
        };
        VaultStatus {
            path: self.path.to_string_lossy().to_string(),
            initialized,
            has_recovery_key,
            item_count,
            trash_count,
            storage_error: self.storage_error.clone(),
        }
    }

    pub fn init(&mut self, mut master_password: String) -> Result<InitResult, String> {
        self.check_storage()?;
        if self.data.is_some() {
            master_password.zeroize();
            return Err(format!(
                "vault already initialized at {}",
                self.path.display()
            ));
        }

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
        let salt_b64 = B64.encode(salt);

        let file = PersistedVaultFile {
            format_version: 1,
            salt_b64: salt_b64.clone(),
            kdf_params: params,
            wrapped_vault_key: wrapped,
            recovery_wrapped_vault_key: Some(recovery_wrapped),
            items: Vec::new(),
        };
        self.persist(&file)?;
        self.data = Some(file);

        Ok(InitResult {
            path: self.path.to_string_lossy().to_string(),
            salt_b64,
            recovery_key: recovery_key_str,
        })
    }

    pub fn unlock(&self, master_password: String) -> Result<VaultKey, String> {
        let master_password = Zeroizing::new(master_password);
        let file = self.require_data()?;
        let salt = B64.decode(&file.salt_b64).map_err(|e| e.to_string())?;
        let bundle = derive_key_bundle(master_password.as_bytes(), &salt, file.kdf_params)
            .map_err(|e| e.to_string())?;
        VaultKey::unwrap(&file.wrapped_vault_key, &bundle.master_encryption_key).map_err(|e| {
            match e {
                VaultError::Decryption => "INVALID_MASTER_PASSWORD".to_string(),
                other => other.to_string(),
            }
        })
    }

    pub fn change_master_password(
        &mut self,
        current_password: String,
        mut new_password: String,
    ) -> Result<(), String> {
        let vk = self.unlock(current_password)?;
        let new_salt = generate_salt();
        let params = KdfParams::desktop_default();
        let new_bundle = derive_key_bundle(new_password.as_bytes(), &new_salt, params);
        new_password.zeroize();
        let new_bundle = new_bundle.map_err(|e| e.to_string())?;
        let new_wrapped = vk
            .wrap(&new_bundle.master_encryption_key)
            .map_err(|e| e.to_string())?;

        let mut next = self.require_data()?.clone();
        next.salt_b64 = B64.encode(new_salt);
        next.kdf_params = params;
        next.wrapped_vault_key = new_wrapped;
        self.persist(&next)?;
        self.data = Some(next);
        Ok(())
    }

    pub fn recover(
        &mut self,
        mut recovery_key: String,
        mut new_password: String,
    ) -> Result<(), String> {
        let file = self.require_data()?;
        let recovery_wrapped = file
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
        let bundle = derive_key_bundle(new_password.as_bytes(), &new_salt, params);
        new_password.zeroize();
        let bundle = bundle.map_err(|e| e.to_string())?;
        let new_wrapped = vk
            .wrap(&bundle.master_encryption_key)
            .map_err(|e| e.to_string())?;

        let mut next = file.clone();
        next.salt_b64 = B64.encode(new_salt);
        next.kdf_params = params;
        next.wrapped_vault_key = new_wrapped;
        self.persist(&next)?;
        self.data = Some(next);
        Ok(())
    }

    pub fn reset(&mut self) -> Result<(), String> {
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        self.data = None;
        self.storage_error = None;
        Ok(())
    }

    pub fn list_items(&self, vk: &VaultKey, deleted: bool) -> Result<Vec<VaultItem>, String> {
        let file = self.require_data()?;
        let mut items = Vec::new();
        for enc in &file.items {
            if enc.deleted == deleted {
                if let Ok(item) = enc.decrypt(vk) {
                    items.push(item);
                }
            }
        }
        Ok(items)
    }

    pub fn find_item(
        &self,
        vk: &VaultKey,
        query: &str,
        deleted: bool,
    ) -> Result<VaultItem, String> {
        let items = self.list_items(vk, deleted)?;
        if let Ok(uuid) = Uuid::parse_str(query) {
            if let Some(item) = items.into_iter().find(|i| i.id == uuid) {
                return Ok(item);
            }
            return Err(format!("item not found: {query}"));
        }

        let q_lower = query.to_lowercase();
        let exact_title: Vec<VaultItem> = items
            .iter()
            .filter(|i| i.title.to_lowercase() == q_lower)
            .cloned()
            .collect();
        if exact_title.len() > 1 {
            return Err(format!(
                "multiple items match '{query}'; specify the item UUID"
            ));
        }
        if let Some(item) = exact_title.into_iter().next() {
            return Ok(item);
        }

        let prefix_matches: Vec<VaultItem> = items
            .into_iter()
            .filter(|i| {
                i.id.to_string().starts_with(&q_lower)
                    || i.title.to_lowercase().contains(&q_lower)
            })
            .collect();
        let count = prefix_matches.len();
        match count {
            0 => Err(format!("item not found: {query}")),
            1 => prefix_matches
                .into_iter()
                .next()
                .ok_or_else(|| format!("item not found: {query}")),
            _ => Err(format!(
                "ambiguous query '{query}' ({count} matches); specify the item UUID"
            )),
        }
    }

    pub fn add_item(&mut self, vk: &VaultKey, item: VaultItem) -> Result<VaultItem, String> {
        let enc = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
        let mut next = self.require_data()?.clone();
        next.items.push(enc);
        self.persist(&next)?;
        self.data = Some(next);
        Ok(item)
    }

    pub fn update_item<F>(
        &mut self,
        vk: &VaultKey,
        id: Uuid,
        mutate: F,
    ) -> Result<VaultItem, String>
    where
        F: FnOnce(&mut VaultItem),
    {
        let mut next = self.require_data()?.clone();
        let pos = next
            .items
            .iter()
            .position(|e| e.id == id && !e.deleted)
            .ok_or_else(|| format!("item not found: {id}"))?;

        let mut item = next.items[pos]
            .decrypt(vk)
            .map_err(|e| e.to_string())?;
        let old_password = match &item.payload {
            VaultItemPayload::Login(l) => Some(l.password.clone()),
            _ => None,
        };

        mutate(&mut item);

        if let (Some(old_pw), VaultItemPayload::Login(l)) = (old_password, &item.payload) {
            if !old_pw.is_empty() && old_pw != l.password {
                item.password_history.push(PasswordHistoryEntry {
                    pw: old_pw,
                    at: Utc::now().to_rfc3339(),
                });
            }
        }

        item.revision += 1;
        item.updated_at = Utc::now();

        next.items[pos] = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
        self.persist(&next)?;
        self.data = Some(next);
        Ok(item)
    }

    pub fn set_item_deleted(
        &mut self,
        vk: &VaultKey,
        id: Uuid,
        deleted: bool,
    ) -> Result<VaultItem, String> {
        let mut next = self.require_data()?.clone();
        let pos = next
            .items
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| format!("item not found: {id}"))?;

        let mut item = next.items[pos]
            .decrypt(vk)
            .map_err(|e| e.to_string())?;
        item.deleted = deleted;
        item.revision += 1;
        item.updated_at = Utc::now();

        next.items[pos] = EncryptedItem::encrypt(&item, vk).map_err(|e| e.to_string())?;
        self.persist(&next)?;
        self.data = Some(next);
        Ok(item)
    }

    pub fn empty_trash(&mut self) -> Result<usize, String> {
        let mut next = self.require_data()?.clone();
        let before = next.items.len();
        next.items.retain(|e| !e.deleted);
        let removed = before - next.items.len();
        self.persist(&next)?;
        self.data = Some(next);
        Ok(removed)
    }

    pub fn audit(&self, vk: &VaultKey) -> Result<(AuditReport, VaultHealthScore), String> {
        let items = self.list_items(vk, false)?;
        let report = audit_vault_items(&items);
        let health = compute_vault_health_score(&items);
        Ok((report, health))
    }

    pub fn export_encrypted(&self) -> Result<VaultExportBundle, String> {
        let file = self.require_data()?;
        Ok(VaultExportBundle {
            format_version: u16::from(file.format_version),
            exported_at: Utc::now(),
            salt_b64: file.salt_b64.clone(),
            kdf_params: file.kdf_params,
            wrapped_vault_key: file.wrapped_vault_key.clone(),
            items: file.items.clone(),
        })
    }

    pub fn import_csv(&mut self, vk: &VaultKey, csv: &str) -> Result<usize, String> {
        let imported = import_csv_logins(csv).map_err(|e| e.to_string())?;
        let count = imported.len();
        let encrypted = imported
            .iter()
            .map(|item| EncryptedItem::encrypt(item, vk))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;

        let mut next = self.require_data()?.clone();
        next.items.extend(encrypted);
        self.persist(&next)?;
        self.data = Some(next);
        Ok(count)
    }

    pub fn export_csv(&self, vk: &VaultKey) -> Result<String, String> {
        let items = self.list_items(vk, false)?;
        export_csv_logins(&items).map_err(|e| e.to_string())
    }

    pub fn create_rotated_backup(&self, max_backups: usize) -> Result<PathBuf, String> {
        self.require_data()?;
        if !self.path.exists() {
            return Err("vault file not found".into());
        }
        let backup_dir = self
            .path
            .parent()
            .ok_or("invalid vault path")?
            .join("backups");
        fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        let dst = backup_dir.join(format!("vault-{ts}.pangolin.json"));
        fs::copy(&self.path, &dst).map_err(|e| e.to_string())?;

        let keep = max_backups.max(1);
        let mut entries: Vec<PathBuf> = fs::read_dir(&backup_dir)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok().map(|d| d.path()))
            .filter(|p| p.is_file())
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

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

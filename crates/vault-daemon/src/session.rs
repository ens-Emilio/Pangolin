use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use vault_core::{
    derive_key_bundle, origin_matches_url, EncryptedItem, ItemMetadata, KdfParams, Result,
    VaultError, VaultItem, VaultKey, WrappedVaultKey,
};
use zeroize::Zeroize;

#[derive(Clone)]
pub struct SessionManager {
    inner: Arc<Mutex<SessionState>>,
}

struct SessionState {
    vault_key: Option<VaultKey>,
    last_activity: Instant,
    auto_lock_timeout: Duration,
    encrypted_items: Vec<EncryptedItem>,
}

impl SessionManager {
    pub fn new(auto_lock_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SessionState {
                vault_key: None,
                last_activity: Instant::now(),
                auto_lock_timeout,
                encrypted_items: Vec::new(),
            })),
        }
    }

    pub fn load_encrypted_items(&self, items: Vec<EncryptedItem>) {
        let mut st = self.inner.lock().unwrap();
        st.encrypted_items = items;
    }

    pub fn unlock(
        &self,
        mut master_password: String,
        salt_b64: &str,
        wrapped: &WrappedVaultKey,
        params: KdfParams,
    ) -> Result<()> {
        let salt = B64
            .decode(salt_b64)
            .map_err(|e| VaultError::Encoding(e.to_string()))?;
        let bundle = derive_key_bundle(master_password.as_bytes(), &salt, params);
        master_password.zeroize();
        let bundle = bundle?;
        let vk = VaultKey::unwrap(wrapped, &bundle.master_encryption_key)?;

        let mut st = self.inner.lock().unwrap();
        st.vault_key = Some(vk);
        st.last_activity = Instant::now();
        Ok(())
    }

    pub fn lock(&self) {
        let mut st = self.inner.lock().unwrap();
        st.vault_key = None;
    }

    pub fn is_unlocked(&self) -> bool {
        let mut st = self.inner.lock().unwrap();
        if st.vault_key.is_some() && st.last_activity.elapsed() >= st.auto_lock_timeout {
            st.vault_key = None;
        }
        st.vault_key.is_some()
    }

    pub fn check_inactivity(&self) -> bool {
        let mut st = self.inner.lock().unwrap();
        if st.vault_key.is_some() && st.last_activity.elapsed() >= st.auto_lock_timeout {
            st.vault_key = None;
            return true;
        }
        false
    }

    pub fn list_for_origin(&self, origin: &str) -> Result<Vec<ItemMetadata>> {
        let mut st = self.inner.lock().unwrap();
        if st.vault_key.is_some() && st.last_activity.elapsed() >= st.auto_lock_timeout {
            st.vault_key = None;
        }
        let vk = st.vault_key.as_ref().ok_or(VaultError::Locked)?.clone();
        st.last_activity = Instant::now();
        let encrypted_items = st.encrypted_items.clone();
        drop(st);

        let mut out = Vec::new();
        for enc in encrypted_items {
            if enc.deleted {
                continue;
            }
            if let Ok(item) = enc.decrypt(&vk) {
                if item.urls().iter().any(|u| origin_matches_url(origin, u)) {
                    out.push(item.metadata());
                }
            }
        }
        Ok(out)
    }

    pub fn decrypt_item(&self, item_id: uuid::Uuid) -> Result<VaultItem> {
        let mut st = self.inner.lock().unwrap();
        let vk = st.vault_key.as_ref().ok_or(VaultError::Locked)?.clone();
        let enc = st
            .encrypted_items
            .iter()
            .find(|i| i.id == item_id && !i.deleted)
            .ok_or(VaultError::Decryption)?
            .clone();
        st.last_activity = Instant::now();
        drop(st);
        enc.decrypt(&vk)
    }
}

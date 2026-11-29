use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use vault_core::{
    compute_totp, derive_key_bundle, generate_passphrase, generate_password, origin_matches_url,
    EncryptedItem, ItemMetadata, KdfParams, PasswordOptions, TotpAlgorithm, TotpConfig, VaultItem,
    VaultKey, WrappedVaultKey,
};

fn js_err<E: std::fmt::Display>(err: E) -> JsValue {
    JsValue::from_str(&err.to_string())
}

/// Encapsulates the unlocked VaultKey inside WASM linear memory so raw key bytes
/// are never exposed to the JavaScript context.
#[wasm_bindgen]
pub struct WasmVault {
    vault_key: Option<VaultKey>,
}

#[wasm_bindgen]
impl WasmVault {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self { vault_key: None }
    }

    #[wasm_bindgen]
    pub fn is_unlocked(&self) -> bool {
        self.vault_key.is_some()
    }

    /// Derives keys via Argon2id + HKDF inside WASM and unwraps the VaultKey.
    #[wasm_bindgen]
    pub fn unlock(
        &mut self,
        mut master_password: String,
        salt_b64: &str,
        wrapped_vault_key_json: &str,
        kdf_params_json: &str,
    ) -> Result<(), JsValue> {
        let salt = B64.decode(salt_b64).map_err(js_err)?;
        let wrapped: WrappedVaultKey =
            serde_json::from_str(wrapped_vault_key_json).map_err(js_err)?;
        let params: KdfParams = serde_json::from_str(kdf_params_json).map_err(js_err)?;

        let bundle = derive_key_bundle(master_password.as_bytes(), &salt, params);
        master_password.zeroize();
        let bundle = bundle.map_err(js_err)?;

        let vk = VaultKey::unwrap(&wrapped, &bundle.master_encryption_key).map_err(js_err)?;
        self.vault_key = Some(vk);
        Ok(())
    }

    /// Immediately drops and zeroizes the VaultKey in WASM memory.
    #[wasm_bindgen]
    pub fn lock(&mut self) {
        self.vault_key = None;
    }

    /// Decrypts a list of EncryptedItem JSON and returns only ItemMetadata matching the given origin.
    #[wasm_bindgen]
    pub fn list_metadata_for_origin(
        &self,
        encrypted_items_json: &str,
        origin: &str,
    ) -> Result<String, JsValue> {
        let vk = self
            .vault_key
            .as_ref()
            .ok_or_else(|| JsValue::from_str("vault is locked"))?;
        let encrypted: Vec<EncryptedItem> =
            serde_json::from_str(encrypted_items_json).map_err(js_err)?;

        let mut matches: Vec<ItemMetadata> = Vec::new();
        for enc in encrypted {
            if enc.deleted {
                continue;
            }
            if let Ok(item) = enc.decrypt(vk) {
                if item.urls().iter().any(|u| origin_matches_url(origin, u)) {
                    matches.push(item.metadata());
                }
            }
        }
        serde_json::to_string(&matches).map_err(js_err)
    }

    #[wasm_bindgen]
    pub fn decrypt_item(&self, encrypted_item_json: &str) -> Result<String, JsValue> {
        let vk = self
            .vault_key
            .as_ref()
            .ok_or_else(|| JsValue::from_str("vault is locked"))?;
        let enc: EncryptedItem = serde_json::from_str(encrypted_item_json).map_err(js_err)?;
        let item = enc.decrypt(vk).map_err(js_err)?;
        serde_json::to_string(&item).map_err(js_err)
    }

    #[wasm_bindgen]
    pub fn encrypt_item(&self, item_json: &str) -> Result<String, JsValue> {
        let vk = self
            .vault_key
            .as_ref()
            .ok_or_else(|| JsValue::from_str("vault is locked"))?;
        let item: VaultItem = serde_json::from_str(item_json).map_err(js_err)?;
        let enc = EncryptedItem::encrypt(&item, vk).map_err(js_err)?;
        serde_json::to_string(&enc).map_err(js_err)
    }
}

#[wasm_bindgen]
pub fn wasm_generate_password(options_json: &str) -> Result<String, JsValue> {
    let opts: PasswordOptions = serde_json::from_str(options_json).map_err(js_err)?;
    generate_password(&opts).map_err(js_err)
}

#[wasm_bindgen]
pub fn wasm_generate_passphrase(word_count: usize, separator: &str) -> Result<String, JsValue> {
    generate_passphrase(word_count, separator).map_err(js_err)
}

#[wasm_bindgen]
pub fn wasm_compute_totp(secret_base32: &str, unix_timestamp_secs: u64) -> Result<String, JsValue> {
    let cfg = TotpConfig {
        secret_base32: secret_base32.to_string(),
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    };
    compute_totp(&cfg, unix_timestamp_secs).map_err(js_err)
}

#[wasm_bindgen]
pub fn wasm_default_kdf_params() -> String {
    serde_json::to_string(&KdfParams::wasm_default()).unwrap_or_default()
}

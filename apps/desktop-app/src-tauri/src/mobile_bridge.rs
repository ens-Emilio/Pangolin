//! Pillar 7 (#161–#170): Mobile (Android & iOS) bridge, policies, autofill & widget models.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileSecurityConfig {
    /// #161 / #165 Biometric unlock enabled (Android Keystore / iOS Secure Enclave)
    pub biometric_unlock: bool,
    /// #163 Android IME Inline Suggestions (API 30+)
    pub android_inline_autofill: bool,
    /// #164 iOS ASCredentialProviderViewController AutoFill
    pub ios_autofill_provider: bool,
    /// #168 Background auto-lock timeout in seconds
    pub background_lock_secs: u64,
    /// #169 Background sync interval in minutes (WorkManager / BGAppRefreshTask)
    pub background_sync_interval_mins: u64,
    /// #170 FLAG_SECURE / screenshot protection + root/jailbreak warning
    pub screen_capture_protection: bool,
    pub warn_on_rooted_device: bool,
}

impl Default for MobileSecurityConfig {
    fn default() -> Self {
        Self {
            biometric_unlock: true,
            android_inline_autofill: true,
            ios_autofill_provider: true,
            background_lock_secs: 60,
            background_sync_interval_mins: 15,
            screen_capture_protection: true,
            warn_on_rooted_device: true,
        }
    }
}

/// #162 Android AutofillService `onSaveRequest` payload
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct MobileAutofillSaveRequest {
    pub package_name: String,
    pub web_domain: Option<String>,
    pub username: String,
    pub password: String,
}

/// #167 Home-screen TOTP widget entry (biometric-gated)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct MobileTotpWidgetEntry {
    pub item_id: String,
    pub label: String,
    pub code: String,
    pub remaining_secs: u64,
}

#[tauri::command]
pub(crate) fn mobile_security_config() -> MobileSecurityConfig {
    MobileSecurityConfig::default()
}

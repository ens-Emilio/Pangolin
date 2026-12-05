use serde::Serialize;
use tauri::WebviewWindow;
use vault_core::{
    compute_totp, generate_passphrase, generate_password, PasswordOptions, TotpAlgorithm,
    TotpConfig,
};

#[tauri::command]
pub(crate) fn generate_password_cmd(options: PasswordOptions) -> Result<String, String> {
    generate_password(&options).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn generate_passphrase_cmd(
    word_count: usize,
    separator: String,
) -> Result<String, String> {
    generate_passphrase(word_count, &separator).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn compute_totp_cmd(
    secret_base32: String,
    unix_timestamp_secs: u64,
) -> Result<String, String> {
    compute_totp(
        &TotpConfig {
            secret_base32,
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        },
        unix_timestamp_secs,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn toggle_content_protection(enabled: bool, window: WebviewWindow) -> Result<(), String> {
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
pub(crate) fn platform_capabilities() -> PlatformCapabilities {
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
pub(crate) fn open_devtools(window: WebviewWindow) {
    #[cfg(debug_assertions)]
    window.open_devtools();
    #[cfg(not(debug_assertions))]
    let _ = window;
}

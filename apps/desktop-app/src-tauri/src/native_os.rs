//! Native OS integrations for Desktop Linux/Windows/macOS:
//! - #114 YubiKey HMAC-SHA1 Challenge-Response via `ykchalresp`
//! - #116–#118 Native Biometric verification (`fprintd-verify` / Polkit on Linux)
//! - #157 OS-level Auto-Type via `xdotool` / `ydotool`

use std::process::Command;

#[tauri::command]
pub(crate) fn native_biometric_prompt(reason: String) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        let _ = reason;
        if let Ok(status) = Command::new("fprintd-verify").status() {
            return Ok(status.success());
        }
        Err("fprintd-verify not available on this Linux host".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = reason;
        Err("native biometric prompt requires platform SDK binding on this OS".into())
    }
}

#[tauri::command]
pub(crate) fn native_yubikey_challenge(slot: u8, challenge_hex: String) -> Result<String, String> {
    if slot != 1 && slot != 2 {
        return Err("YubiKey slot must be 1 or 2".into());
    }
    let slot_flag = format!("-{slot}");
    let output = Command::new("ykchalresp")
        .args([slot_flag.as_str(), "-x", challenge_hex.trim()])
        .output()
        .map_err(|e| format!("ykchalresp not available: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[tauri::command]
pub(crate) fn native_autotype_text(text: String) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var("WAYLAND_DISPLAY").is_ok() {
            let status = Command::new("ydotool")
                .args(["type", "--", &text])
                .status()
                .map_err(|e| format!("ydotool not available: {e}"))?;
            if status.success() {
                return Ok(());
            }
            return Err(format!("ydotool exited with {status}"));
        }
        let status = Command::new("xdotool")
            .args(["type", "--clearmodifiers", "--delay", "12", "--", &text])
            .status()
            .map_err(|e| format!("xdotool not available: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("xdotool exited with {status}"))
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = text;
        Err("native auto-type currently supports Linux (X11/Wayland)".into())
    }
}

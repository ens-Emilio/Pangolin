use std::time::Duration;

use arboard::Clipboard;
use tokio::task::JoinHandle;
use zeroize::Zeroize;

/// Copies a secret to the OS clipboard and schedules automatic clearing after `clear_after`.
pub fn copy_with_auto_clear(
    mut secret: String,
    clear_after: Duration,
) -> std::result::Result<JoinHandle<()>, String> {
    let mut clipboard = Clipboard::new().map_err(|e| e.to_string())?;
    clipboard.set_text(secret.clone()).map_err(|e| e.to_string())?;
    let expected = secret.clone();
    secret.zeroize();

    let handle = tokio::spawn(async move {
        tokio::time::sleep(clear_after).await;
        if let Ok(mut cb) = Clipboard::new() {
            if let Ok(current) = cb.get_text() {
                if current == expected {
                    let _ = cb.clear();
                }
            }
        }
    });
    Ok(handle)
}

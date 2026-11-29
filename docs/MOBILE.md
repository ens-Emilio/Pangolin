# Pangolin Mobile (Android & iOS — Tauri v2 Mobile)

O núcleo `apps/desktop-app/src-tauri/src/lib.rs` já expõe `#[cfg_attr(mobile, tauri::mobile_entry_point)]`, permitindo compilar o Pangolin para **Android** e **iOS** com Tauri v2 Mobile:

## Android
```bash
cd apps/desktop-app
cargo tauri android init
cargo tauri android dev
```

## iOS (macOS + Xcode)
```bash
cd apps/desktop-app
cargo tauri ios init
cargo tauri ios dev
```

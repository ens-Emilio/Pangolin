# Pangolin Mobile — Android (Tauri v2 + Native AutofillService)

## Estrutura Android (`apps/desktop-app/src-tauri/gen/android`)
- **`MainActivity.kt`**: Activity principal com `FLAG_SECURE` ativo por padrão (proteção anti-screenshot/gravação).
- **`PangolinAutofillService.kt`**: Implementação nativa de `android.service.autofill.AutofillService` (Android 8.0+ / API 26+) que inspeciona `AssistStructure`, detecta campos de usuário/e-mail e senha (`autofillHints` + `inputType` + `webDomain`) e responde com `FillResponse` e `SaveInfo`.
- **`AndroidManifest.xml` & `res/xml/autofill_service.xml`**: Declaração do serviço com `android.permission.BIND_AUTOFILL_SERVICE` e `USE_BIOMETRIC`.
- **CI/CD**: `.github/workflows/android.yml` compila o APK Android (`aarch64`) automaticamente no GitHub Actions.

## Build Local (requer Android SDK + NDK)
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cd apps/desktop-app
export ANDROID_HOME=~/Android/Sdk
export NDK_HOME=$ANDROID_HOME/ndk/26.3.11579264
pnpm tauri android build --apk --target aarch64
```

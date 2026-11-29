# Matriz de Implementação & Check de Gaps — 100 Features (v0.1.31)

Este documento registra o status real e transparente de cada uma das 100 features planejadas para o **Pangolin Zero-Knowledge Vault**.

## Resumo do Check de Gaps
- **Implementadas no núcleo (`vault-core`), CLI (`pangolin-cli`), `sync-server`, `desktop-app`, `browser-extension`, `vscode-extension` e CI/CD**:
  - **Criptografia & Segurança**: Argon2id, HKDF-SHA256, XChaCha20-Poly1305, `zeroize`, `secure_memory_lock_hint` (`v0.1.28`), `verify_hmac_challenge_proof` (`v0.1.28`), Recovery Key 256-bit, Keyfile Mixing (`mix_password_with_keyfile`), `SecurityPolicy`, `SecurityEvent`, Anti-screenshot (`toggle_content_protection`), CSP endurecido, Auto-lock por inatividade (5 min), Limpeza de clipboard (20s), Alterar Senha Mestre e Resetar Cofre.
  - **Modelos & Itens**: Login, Nota Segura, Cartão, TOTP Seed, Identidade, Chave SSH, Chave GPG, Segredo API/`.env`, Licença de Software, Banco de Dados, Wi-Fi (+ gerador de payload QR), Campos Personalizados (`CustomField`) e Histórico de Senhas (`PasswordHistoryEntry`).
  - **Auditoria & Import/Export**: Pontuação de Saúde do Cofre (`VaultHealthScore` 0–100), HIBP *k-anonymity* (`hibp_k_anonymity_parts`), alerta de URLs HTTP, Import/Export CSV (Chrome/Firefox/Bitwarden), Export JSON criptografado, e exportadores DevOps (`pangolin export-k8s`, `pangolin export-tfvars`).
  - **CLI, IDE & DevOps (`crates/pangolin-cli`, `apps/vscode-extension`)**: `pangolin gen`, `pangolin passphrase`, `pangolin totp`, `pangolin hibp`, `pangolin run -- <cmd>`, `pangolin completions <bash|zsh|fish>`, `docker-compose.yml` e extensão VS Code (`apps/vscode-extension`).
  - **Servidor, Sync & Compartilhamento (`crates/sync-server`, `vault-core::sync_providers`)**: WebAuthn/FIDO2 credentials, **Pangolin Send** (`create_pangolin_send` / `open_pangolin_send`), `user_devices`, `teams`, `emergency_access`, além de `LanPeerAnnouncement` e `SyncProviderConfig` (WebDAV/S3/LAN).
  - **UI/UX, Extensão & Mobile**: Logo SVG pangolim enrolado, paleta **Black / White / High-Contrast WCAG AAA**, Temas Personalizados, 3 idiomas (`pt-BR`, `en`, `es`), manifesto Safari WebExtension (`safari.mv3.json`), comando Tauri `platform_capabilities` (`v0.1.29`) e guia Tauri Mobile (`docs/MOBILE.md`, `v0.1.30`).

## Gaps Dependentes de Hardware / SDK Nativo de SO (Roadmap futuro)
Os itens abaixo possuem hooks de detecção (`platform_capabilities`) ou guias de arquitetura (`docs/MOBILE.md`), mas a integração final com drivers/SDKs nativos ou serviços externos permanece para fases dedicadas:
- **Biometria nativa** (Touch ID / Windows Hello / fprintd) e **YubiKey HMAC-SHA1** via USB HID (hook de detecção em `platform_capabilities`).
- **App Mobile nativo** (Android Autofill Service / iOS AutoFill Credential Provider — guia em `docs/MOBILE.md`).
- **System Tray / Auto-Type global** (simulação de teclado OS-level via X11/Wayland/Win32/Accessibility API — hook de detecção em `platform_capabilities`).
- **Integrações externas de nuvem/enterprise** (SimpleLogin/AnonAddy API ao vivo, SCIM/OIDC enterprise).

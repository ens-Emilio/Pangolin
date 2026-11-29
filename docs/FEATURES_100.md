# Matriz de Implementação & Check de Gaps — 100 Features (v0.3.0)

Este documento registra o status real e transparente de cada uma das 100 features planejadas para o **Pangolin Zero-Knowledge Vault**.

## Resumo do Check de Gaps
- **Implementadas no núcleo (`vault-core`), CLI (`pangolin-cli`), `sync-server`, `desktop-app`, `browser-extension` e CI/CD**:
  - **Criptografia & Segurança**: Argon2id, HKDF-SHA256, XChaCha20-Poly1305, `zeroize`, Recovery Key 256-bit, Keyfile Mixing (`mix_password_with_keyfile`), `SecurityPolicy`, `SecurityEvent`, Anti-screenshot (`toggle_content_protection`), CSP endurecido, Auto-lock por inatividade (5 min), Limpeza de clipboard (20s), Alterar Senha Mestre e Resetar Cofre.
  - **Modelos & Itens**: Login, Nota Segura, Cartão, TOTP Seed, Identidade, Chave SSH, Chave GPG, Segredo API/`.env`, Licença de Software, Banco de Dados, Wi-Fi (+ gerador de payload QR), Campos Personalizados (`CustomField`) e Histórico de Senhas (`PasswordHistoryEntry`).
  - **Auditoria & Import/Export**: Pontuação de Saúde do Cofre (`VaultHealthScore` 0–100), HIBP *k-anonymity* (`hibp_k_anonymity_parts`), alerta de URLs HTTP, Import/Export CSV (Chrome/Firefox/Bitwarden) e Export JSON criptografado.
  - **CLI & DevOps (`crates/pangolin-cli`)**: `pangolin gen`, `pangolin passphrase`, `pangolin totp`, `pangolin hibp`, `pangolin run -- <cmd>` (injeção segura sem gravar `.env`), `pangolin completions <bash|zsh|fish>` e `docker-compose.yml` para self-hosting em 1 comando.
  - **Servidor & Compartilhamento (`crates/sync-server`)**: WebAuthn/FIDO2 credentials, schema e envelopes **Pangolin Send** (`create_pangolin_send` / `open_pangolin_send`), tabelas de `user_devices`, `teams` e `emergency_access`.
  - **UI/UX & Extensão**: Logo SVG pangolim enrolado, paleta **Black / White / High-Contrast WCAG AAA**, área de Temas Personalizados, 3 idiomas (`pt-BR`, `en`, `es`) na UI e READMEs, manifesto Safari WebExtension (`safari.mv3.json`) e verificação de domínio anti-phishing.

## Gaps Dependentes de Hardware / SDK Nativo de SO (Roadmap v0.4.0+)
Os itens abaixo dependem de APIs nativas específicas de hardware/SO ou serviços externos de terceiros e ficam mapeados para fases dedicadas:
- **Biometria nativa** (Touch ID / Windows Hello / fprintd) e **YubiKey HMAC-SHA1** via USB HID.
- **App Mobile nativo** (Android Autofill Service / iOS AutoFill Credential Provider).
- **Plugins de terceiros** (VS Code extension, Neovim plugin, Terraform Provider, Kubernetes External Secrets).
- **Integrações externas de nuvem** (WebDAV/S3/Google Drive/Dropbox, SimpleLogin/AnonAddy API, SCIM/OIDC enterprise).
- **System Tray / Auto-Type global** (simulação de teclado OS-level via X11/Wayland/Win32/Accessibility API).

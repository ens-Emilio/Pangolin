# Changelog

Todas as mudanças notáveis neste projeto serão documentadas neste arquivo.
O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [0.1.0] - 2026-11-29

### Adicionado
- Núcleo criptográfico `vault-core` em Rust com **Argon2id**, **HKDF-SHA256**, **XChaCha20-Poly1305**, **TOTP (RFC 6238)**, gerador CSPRNG, auditoria de senhas e `zeroize`.
- Ponte WebAssembly `vault-wasm` mantendo chaves encapsuladas na memória linear WASM.
- Daemon local `vault-daemon` com sessão em memória, autolock, limpeza de clipboard e Native Messaging.
- Servidor de sincronização `sync-server` (Axum + SQLite) com autenticação Zero-Knowledge e 2FA TOTP.
- Aplicativo Desktop Tauri v2 (`apps/desktop-app`) com React 19, Tailwind CSS v4, ícone SVG de pangolim enrolado, paleta monocromática **Black or White**, área dedicada para **Temas Personalizados**, bloqueio automático por inatividade (5 min) e limpeza de clipboard (20s).
- Extensão de navegador (`apps/browser-extension`) para Chromium (MV3) e Firefox com verificação de domínio contra phishing.
- Relatório de auditoria de segurança (`docs/SECURITY_AUDIT.md`), política de segurança (`SECURITY.md`) e licença **MIT**.

### Segurança
- CSP endurecido em `apps/desktop-app/src-tauri/tauri.conf.json` (removido `unsafe-eval`, wildcards `*` e `devtools: true` em produção).
- Removido diretório legado `apps/desktop-app/ui/` não utilizado.

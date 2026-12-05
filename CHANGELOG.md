# Changelog

Todas as mudanças notáveis neste projeto serão documentadas neste arquivo.
O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [0.1.47] - 2026-12-05

### Corrigido
- Alinhamento de `@tauri-apps/api` (`~2.12.0`) com `tauri` (`2.12.7`) e sincronização de `Cargo.lock`/`pnpm-lock.yaml` para builds de release limpos em Linux, macOS e Windows.
- Ordem de build/typecheck da extensão de navegador e relatório `cargo audit` no CI.

## [0.1.46] - 2026-12-05

### Adicionado
- **Ecossistema & Fuzzing (`v0.1.46`)**:
  - Integração **Terraform** (`integrations/terraform-provider-pangolin/`) (`#129`).
  - Integração **Rofi / Wofi** para Linux (`integrations/rofi-pangolin/pangolin-rofi.sh`) (`#195`).
  - Target de fuzzing `cargo-fuzz` para parsers críticos (`crates/vault-core/fuzz/fuzz_targets/fuzz_importers.rs`) (`#200`).

## [0.1.45] - 2026-12-05

### Adicionado
- **Android & Linux Native OS (`v0.1.45`)**:
  - `BiometricHelper.kt` com `BiometricPrompt` nativo para Android (`#161`).
  - `native_os.rs` no Desktop Tauri com comandos nativos `native_biometric_prompt` (`fprintd-verify`), `native_yubikey_challenge` (`ykchalresp`) e `native_autotype_text` (`xdotool`/`ydotool`) (`#114`, `#118`, `#157`).

## [0.1.44] - 2026-12-05

### Adicionado
- **Bloco 1 end-to-end (`v0.1.44`)**:
  - Comandos Tauri `shamir_split_cmd` e `shamir_combine_cmd` expostos no Desktop (`#102`).
  - **Travel Mode** integrado ao filtro de itens do Desktop (`#158`).
  - Captura automática de submissão de formulários (`CREDENTIAL_SUBMITTED`) na extensão de navegador (`#141`, `#142`).
  - Endpoint `/api/v1/enterprise/capabilities` no `sync-server`.

## [0.1.43] - 2026-12-05

### Adicionado
- **Supply-Chain Hardening & SBOM (`v0.1.43`)**:
  - Geração automática de **SBOM CycloneDX** (`pangolin-sbom.cdx.json`) anexada a cada release em `.github/workflows/release.yml` (#199).

## [0.1.42] - 2026-12-05

### Adicionado
- **Sync Server Observability end-to-end (`v0.1.42`)**:
  - Endpoints `/healthz` (JSON com status e versão) e `/metrics` (formato Prometheus) no `sync-server` (#176).
- **CLI Criptografia v2 end-to-end**:
  - `pangolin vault merkle` para calcular a raiz Merkle SHA-256 de integridade do cofre (#108).
  - `pangolin vault benchmark --target-ms <ms>` para calibração adaptativa do Argon2id na máquina local (#101).

## [0.1.41] - 2026-12-05

### Adicionado
- **Desktop Pro UX end-to-end (`v0.1.41`)**:
  - Busca avançada com operadores (`is:weak`, `is:reused`, `has:totp`, `tag:<nome>`, `older:90d`) integrada diretamente na barra de busca principal do [App.tsx](apps/desktop-app/src/App.tsx) (#154).
  - Download de **Emergency Kit** imprimível em HTML diretamente no painel de exportação (#159).

## [0.1.40] - 2026-12-05

### Adicionado
- **Extensão de Navegador Pro end-to-end (`v0.1.40`)**:
  - `content.ts` integrado com `smartAutofill.ts`: varredura recursiva de Shadow DOM, autofill de campos TOTP (`one-time-code`), bloqueio em formulários HTTP inseguros, detector de homógrafos IDN/Punycode e atalho global `Ctrl+Shift+L` / `Cmd+Shift+L`.
  - `background.ts` registra ações de menu de contexto (`CONTEXT_MENU_ACTIONS`) para preenchimento rápido em campos editáveis.

## [0.1.39] - 2026-12-05

### Adicionado
- **CLI TUI Interativa & Gestão Completa do Cofre** (`crates/pangolin-cli/src/tui.rs`, `vault.rs`, `cli.rs`, `helpers.rs`, `docs/USAGE.md`).
- **Injeção de segredos em memória no `pangolin run`** resolvendo `pangolin://<item>/<field>` em variáveis de ambiente e `--env-file` (#121, #122).
- **Histórico de Senhas end-to-end**: `pangolin item history <query> --restore <n>` no CLI + visualização e restauração em 1 clique no Desktop (#125, #151).
- **Restauração/Merge de Backup Criptografado (`VaultExportBundle`)** no `vault-core`, CLI (`pangolin import encrypted`) e Desktop (#131).
- **Importadores dedicados de migração** (Bitwarden JSON, KeePass CSV, 1Password CSV, Browser CSV, Apple Passwords, Dashlane/LastPass) no `vault-core`, CLI e Desktop (#132–#140).
- **Novos comandos CLI DevOps**: `pangolin doctor`, `pangolin diff`, `pangolin service-token`, `pangolin ssh-agent`, `pangolin gpg-agent` e `pangolin export eso` (#123–#130).
- **Extensão de Navegador**: `nativeBridge.ts`, `syncClient.ts`, empacotamento `scripts/package.mjs`, `STORE.md` e módulo `smartAutofill.ts` (#141–#150, #194).
- **Núcleo v2 (`vault-core` & `sync-server`)**: `crypto_v2.rs` (Shamir, Duress, Auto-wipe, rotação de `VaultKey`, backup assinado, Merkle Tree, Envelope PQ), `passkeys.rs`, `mobile_bridge.rs`, `enterprise.rs` e `.well-known/security.txt`.
- **Qualidade, Testes & CI**: monorepo `pnpm-workspace.yaml`, **20 testes Vitest** (`desktop-app` + `browser-extension`), `cargo clippy`, `rustsec/audit-check` e **0 `.unwrap()`** em código Rust de produção.
- **Documentação**: `docs/ROADMAP_200.md` e `docs/SECURITY_AUDIT.md` atualizados.

## [0.1.38] - 2026-11-30

### Segurança

- O servidor passa a exigir segredos próprios e usa OPAQUE para autenticação. Na troca de TOTP, o fator anterior continua ativo até a confirmação.
- O cofre criptografa o histórico de senhas, a lixeira e os campos personalizados. O primeiro desbloqueio migra os dados legados armazenados pelo desktop. Um arquivo de cofre ilegível bloqueia a criação de outro no mesmo local.
- O helper Git entrega credenciais somente para a origem configurada. O daemon desbloqueia o cofre pelo Native Messaging e encerra sessões por inatividade.

### Corrigido

- A sincronização incremental usa um cursor do servidor. A importação CSV preserva campos com aspas e quebras de linha. Os geradores usam aleatoriedade criptográfica e o TOTP segue a RFC 6238.
- A extensão importa backups criptografados e confere a origem da aba antes de preencher senhas. O Android usa o mesmo cofre do desktop e vincula o preenchimento ao pacote e à assinatura do aplicativo.
- O workflow mantém a release em rascunho até anexar os checksums e a assinatura Sigstore. A assinatura PGP continua opcional.

### Migração

- Para atualizar o servidor, configure os novos segredos, reinscreva as contas legadas e faça um pull completo nos clientes. A reinscrição preserva os dados sincronizados, o envelope da chave e o MFA. Consulte o [guia de migração](docs/sync-auth.md).

## [0.1.37] - 2026-11-29

### Adicionado
- **Projeto Android Nativo (Tauri v2 Mobile) + `PangolinAutofillService` em Kotlin** (`apps/desktop-app/src-tauri/gen/android/`):
  - `MainActivity.kt` com `FLAG_SECURE` ativo por padrão.
  - `PangolinAutofillService.kt` implementando `AutofillService` (API 26+) com leitura de `AssistStructure`, detecção de campos de usuário/e-mail/senha, `FillResponse` e `SaveInfo`.
  - `AndroidManifest.xml`, `res/xml/autofill_service.xml`, `build.gradle.kts` e workflow CI `.github/workflows/android.yml` (#70).
  - `[lib] crate-type = ["staticlib", "cdylib", "rlib"]` em `apps/desktop-app/src-tauri/Cargo.toml`.

## [0.1.36] - 2026-11-29

### Adicionado
- **Leitor de QR Code TOTP (`apps/desktop-app/src/utils/qrTotp.ts`)** via `BarcodeDetector` + parser `otpauth://` (#49).
- **Modal de Resolução Visual de Conflitos (`ConflictResolverModal.tsx`)** comparando versão local vs servidor lado a lado (#68).
- **Atalhos remapeáveis (`apps/desktop-app/src/utils/hotkeys.ts`)** com persistência em `localStorage` (#99).
- **7 idiomas na UI (`PT / EN / ES / FR / DE / JA / ZH`)** consolidados e verificados (#100).

## [0.1.35] - 2026-11-29

### Adicionado
- **Módulo de Equipes (`crates/sync-server/src/teams.rs`)**: RBAC (`Reader`/`Editor`/`Admin`), `OrgPasswordPolicy`, `TeamAuditEntry`, `ScimUserProvision` e `OidcProviderConfig` (#86–#92).

## [0.1.34] - 2026-11-29

### Adicionado
- **Git Credential Helper (`pangolin git-credential get`)** lendo protocolo `gitcredentials(7)` via stdin (#79).
- **Plugin Neovim (`apps/neovim-plugin/lua/pangolin.lua`)** com comandos `:PangolinGen`, `:PangolinPassphrase` e `:PangolinTotp` (#80).

## [0.1.33] - 2026-11-29

### Adicionado
- **Provedores de E-mail Alias (`vault-core::alias`)**: construtor de requisições autenticadas e parser para SimpleLogin, AnonAddy e DuckDuckGo (#32).
- **Importação/Exportação KeePass XML & KDBX4 (`vault-core::kdbx`)**: container binário com header KDBX4 + Argon2id + XChaCha20-Poly1305 (#47, #48).
- **Sync LAN UDP broadcast (`broadcast_lan_peer`) & URLs de provedores WebDAV/S3/Drive/Dropbox (`build_provider_blob_url`)** em `vault-core::sync_providers` (#66, #67).

## [0.1.32] - 2026-11-29

### Adicionado
- **Handshake mútuo SRP-6a (`crates/sync-server/src/srp.rs`)** com provas `M1`/`M2` em tempo constante (#1).
- **Servidor `ssh-agent` (`crates/vault-daemon/src/ssh_agent.rs`)** servindo protocolo OpenSSH em `SSH_AUTH_SOCK` (#19, #77).
- **Assinatura Cosign keyless + PGP opcional** no workflow `.github/workflows/release.yml` (#12).

## [0.1.31] - 2026-11-29

### Alterado / Consolidado
- **Verificação completa do monorepo**: `pnpm build` (TypeScript + Vite) e `cargo test --workspace` validados em todos os crates (`vault-core`, `vault-wasm`, `vault-daemon`, `sync-server`, `pangolin-cli`, `desktop-app/src-tauri`).
- **Documentação final sincronizada** (`README.md`, `README.en.md`, `README.es.md`, `docs/FEATURES_100.md`, `docs/MOBILE.md`) consolidando as releases `v0.1.28` a `v0.1.31`.

## [0.1.30] - 2026-11-29

### Adicionado
- **Extensão VS Code (`apps/vscode-extension`)** integrada ao `pangolin-cli` (#80).
- **Guia Tauri Mobile (`docs/MOBILE.md`)** para Android e iOS (#70).

## [0.1.29] - 2026-11-29

### Adicionado
- **Comando Tauri `platform_capabilities`** detectando provedores nativos do SO (Touch ID / Windows Hello / Polkit-fprintd, YubiKey HMAC, System Tray, Atalho Global e Auto-Type) (#2, #3, #44, #45, #46).

## [0.1.28] - 2026-11-29

### Adicionado
- **Verificação HMAC-SHA256 endurecida (`verify_hmac_challenge_proof`)** em `crates/sync-server/src/auth.rs` (#1).
- **Helper de proteção de memória (`secure_memory_lock_hint`)** em `crates/vault-core/src/crypto.rs` (#10).

## [0.1.27] - 2026-11-29

### Adicionado
- **Exportadores Kubernetes (`pangolin export-k8s`) e Terraform (`pangolin export-tfvars`)** no `pangolin-cli` (#81).
- Verificação completa (`pnpm build` + `cargo test --workspace`) consolidando as releases `v0.1.23` a `v0.1.27`.

## [0.1.26] - 2026-11-29

### Adicionado
- **Módulo `vault-core::sync_providers`**: `LanPeerAnnouncement` para sync P2P/LAN (#66) e `SyncProviderConfig` para WebDAV / S3-compatible / LAN (#67).

## [0.1.25] - 2026-11-29

### Adicionado
- **Protocolo IPC local (`crates/vault-daemon/src/ipc.rs`)** para automações locais (#84) e estrutura de **SSH Agent (`SshAgentIdentity`)** (#77).
- **Ponte Native Messaging (`syncSessionWithDaemon`)** na extensão de navegador (#63).

## [0.1.24] - 2026-11-29

### Adicionado
- **Regras customizadas do gerador por site** salvas por domínio (#34).
- **Layout 3 Colunas** (`Pastas | Formulário | Lista`) com toggle rápido (#53).
- **Drag & Drop** de credenciais para pastas na barra lateral (#54).

## [0.1.23] - 2026-11-29

### Adicionado
- **Anexos Criptografados (`encrypt_attachment` / `decrypt_attachment`)** com XChaCha20-Poly1305 em `vault-core` (#25).
- **Envelope E2E de Cofre Compartilhado (`wrap_shared_vault_key` / `unwrap_shared_vault_key`)** em `vault-core` (#86).
- Novos testes unitários em `crates/vault-core/tests/advanced_tests.rs`.

## [0.1.22] - 2026-11-29

### Verificado & Documentado
- Verificação completa de build (`pnpm build`) e testes do workspace Rust (`cargo test --workspace`) consolidando todas as entregas de `v0.1.18` a `v0.1.22`.

## [0.1.21] - 2026-11-29

### Adicionado
- **Fila Offline-First de sincronização (`enqueueOfflineSyncOp`, `readOfflineSyncQueue`, `clearOfflineSyncQueue`)** (#71).

## [0.1.20] - 2026-11-29

### Adicionado
- **Backup local com rotação (`create_rotated_backup`)** no backend Tauri mantendo os últimos N snapshots criptografados (#69).
- **Resolução de conflitos de sincronização (`resolveSyncConflict`)** (#68).

## [0.1.19] - 2026-11-29

### Adicionado
- **Autofill de Cartões (`cc-name`, `cc-number`, `cc-exp`, `cc-csc`)** em formulários de checkout na extensão de navegador (#59).

## [0.1.18] - 2026-11-29

### Adicionado
- **Campos Personalizados (`chave=valor`)** por credencial na UI desktop (#28).

## [0.1.17] - 2026-11-29

### Adicionado
- **Modo Headless / CI (`PANGOLIN_SERVICE_TOKEN` / `PANGOLIN_CI_MODE`)** no `pangolin-cli` (#85).
- **Verificação SHA-256 checksums** no workflow `.github/workflows/release.yml` (#12).

## [0.1.16] - 2026-11-29

### Adicionado
- **`sync-server`**: tabelas de **RBAC (`team_members`)** (#89), **Políticas Organizacionais (`team_policies`)** (#90), **Logs de Auditoria de Equipe (`team_audit_logs`)** (#91) e endpoint **OIDC/SCIM** (`/api/v1/auth/oidc/config`) mantendo custódia Zero-Knowledge das chaves (#92).

## [0.1.15] - 2026-11-29

### Adicionado
- **Gerador de E-mail Alias aleatório** no formulário de credenciais (#32).
- **Parser automático de URI `otpauth://`** no campo TOTP para colar QR/URI diretamente (#49).

## [0.1.14] - 2026-11-29

### Adicionado
- **Parâmetros Argon2id configuráveis na UI** (Memória MiB, Iterações, Paralelismo) (#9).
- **Alerta de senhas antigas (> 90 dias)** no painel de Auditoria (#37).
- **Exportação de chave pública SSH com 1 clique** nos itens do tipo `ssh` (#83).

## [0.1.13] - 2026-11-29

### Adicionado
- **Seletor de Perfis / Múltiplos Cofres** (`Pessoal`, `Trabalho`, `Cliente`) na tela inicial (#73).
- **Atalho de bloqueio remapeável** (`Ctrl+<Tecla>`) no painel Temas/Configurações (#99).

## [0.1.12] - 2026-11-29

### Adicionado
- **Duress Password (Cofre Oculto)** na UI desktop: senha de coação que abre um cofre vazio inofensivo sem expor os dados reais (#6).
- **Bloqueio automático ao ocultar/suspender a janela** (`visibilitychange`) configurável na UI (#13).
- **Pangolin Send UI** no painel Exportar: criptografia local AES-256-GCM com chave no fragmento `#key=` (#88).

## [0.1.11] - 2026-11-29

### Adicionado
- **Extensão de Navegador**: bloqueio de autofill em `iframes` cross-origin (#62), detecção de novos logins/trocas de senha no submit (#56/#57), autofill de campo TOTP de 6 dígitos (#58) e matching configurável por `exact` / `base_domain` / `regex` (#60).

## [0.1.10] - 2026-11-29

### Adicionado
- **Seletor e Filtro por Tipo de Item** na UI desktop (Login, Nota Segura, Cartão, Identidade, SSH, GPG, API/`.env`, Licença, DB, Wi-Fi) (#16–#24).
- **Lixeira (Trash) com retenção de 30 dias** na UI com restauração e esvaziamento (#30).
- **Histórico de Senhas** automático por credencial (últimas 10 alterações) (#29).

## [0.1.9] - 2026-11-29

### Adicionado
- **Keyfile local opcional** na tela de desbloqueio/criação do cofre (#7).
- **PIN Rápido (4–8 dígitos)** configurável no painel de segurança (#5).
- **Pastas (Folders)** no formulário de credenciais e filtro por pasta na lista (#26).
- **Rate Limiter** anti-brute-force (`RateLimiter`) em `crates/sync-server/src/lib.rs` (#75).

## [0.1.8] - 2026-11-29

### Adicionado
- **Auto-Destruição após 5 tentativas falhas** configurável na UI (#8).
- **Logs Locais de Segurança** exibidos no painel de Auditoria (#15).
- **Consulta HIBP *k-anonymity* real na UI** (SHA-1 prefixo de 5 chars, zero vazamento) (#36).
- **Alerta de domínios com 2FA disponível** sem TOTP configurado (#39).
- **Git Credential Helper (`pangolin git-credential`)** no `pangolin-cli` (#79).

## [0.1.7] - 2026-11-29

### Adicionado
- **7 idiomas completos** na UI desktop: `pt-BR`, `en`, `es`, `fr`, `de`, `ja`, `zh` (#100).
- **Desfazer (Undo)** com toast de 6s ao excluir credenciais (#55).
- **Filtro rápido por Status** (Todos / Fracas / Sem TOTP) (#43) e **alerta visual HTTP** em URLs sem HTTPS (#38).
- **Extensão de Navegador**: Menu de contexto para gerar senha forte (#61) e Badge contador de credenciais correspondentes (#65).

## [0.1.6] - 2026-11-29

### Adicionado
- **Teclado Virtual** opcional na tela de desbloqueio (#14).
- **Estimativa de tempo de quebra** no `EntropyMeter` (#35).
- **Busca Fuzzy** tolerante a erros de digitação (#42).
- **Cópia de TOTP em 1 clique** (#50), **abertura segura de URL externo** (#51) e **Modo Compacto / Confortável** (#52).
- **Importar/Exportar `.json` de Temas Personalizados** (#94), **Tema Auto (SO)** via `prefers-color-scheme` (#95) e **Controle de Zoom / Tamanho da Fonte (14px–20px)** (#97).

## [0.1.5] - 2026-11-29

### Adicionado
- **Favoritos** com botão estrela, fixação no topo e filtro dedicado na lista do cofre.
- **Gerador de Passphrases (Diceware)** + **Histórico da sessão** (últimas 10 senhas/passphrases geradas) na UI desktop.
- **Pontuação de Saúde do Cofre (0–100)** no painel Auditoria.
- **Editor Visual de Tema Personalizado** (seletores de cor em tempo real para `bg`, `surface`, `text` e `primary` + reset).

## [0.1.4] - 2026-11-29

### Adicionado
- **Command Palette (`Ctrl+Shift+P`)** no app desktop.
- **Import/Export CSV** diretamente no painel Exportar da UI desktop.
- **Botão Alto Contraste (WCAG AAA)** e **Anti-Screenshot (`toggle_content_protection`)** no painel Temas/Configurações.
- **Rotas HTTP completas no `sync-server`**: `POST/GET /api/v1/send`, `GET/POST /api/v1/devices`, `GET/POST /api/v1/teams`, `GET/POST /api/v1/emergency`.
- Removidas as releases/tags antigas `v0.2.0` e `v0.3.0` para manter o versionamento linear `0.1.x`.

## [0.1.3] - 2026-11-29

### Adicionado
- **Primeiro Acesso ("Criar Novo Cofre")**, **Alterar Senha Mestre** e **Resetar Cofre** com confirmação em 2 etapas no app desktop.
- **`vault-core::advanced`**: Keyfile mixing, HIBP *k-anonymity*, `VaultHealthScore` (0–100), `PangolinSendEnvelope`, Wi-Fi QR payload, Import/Export CSV, `SecurityPolicy`, `SecurityEvent`, `CustomField`, `PasswordHistoryEntry` e modelos estendidos (Identidade, SSH, GPG, API/`.env`, Licença, DB, Wi-Fi).
- **CLI oficial (`crates/pangolin-cli`)**: `gen`, `passphrase`, `totp`, `hibp`, `run -- <cmd>` e `completions <bash|zsh|fish>`.
- **`sync-server` & Self-Hosting**: tabelas de `pangolin_sends`, `user_devices`, `teams`, `emergency_access` e `docker-compose.yml`.
- **Acessibilidade & Extensão**: modo **Alto Contraste (WCAG AAA)**, proteção anti-screenshot (`toggle_content_protection`) e manifesto **Safari WebExtension** (`safari.mv3.json`).
- **Matriz de 100 Features & Check de Gaps**: [docs/FEATURES_100.md](docs/FEATURES_100.md).

## [0.2.0] - 2026-11-29

### Adicionado
- **Chave de Recuperação Local 256-bit (`RecoveryKey`)** sem backdoor em `vault-core` e no app desktop (`create_vault`, `unlock_with_recovery_key`).
- **Persistência Cifrada em Disco** no app desktop (`vault.pangolin.json` gravado atomicamente com permissão `0600` em Unix).
- **Internacionalização em 3 idiomas (`pt-BR`, `en`, `es`)** na UI desktop e documentação (`README.md`, `README.en.md`, `README.es.md`).
- **Suporte WebAuthn/FIDO2** no `sync-server` (`/api/v1/auth/webauthn/register`, `/api/v1/auth/webauthn/credentials`).
- **Paridade visual na extensão** (`apps/browser-extension`): ícone SVG de pangolim enrolado e paleta monocromática Black or White.
- **GitHub Actions CI/CD** (`.github/workflows/ci.yml` e `release.yml`) para testes automáticos e build multiplataforma de releases.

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

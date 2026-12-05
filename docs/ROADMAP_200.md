# Plano de Lançamento — 100 Novas Features do Pangolin (#101–#200)

Este plano organiza **100 novas features** em **10 pilares temáticos** e **ondas incrementais na série `v0.1.x` (`v0.1.39`, `v0.1.40`, `v0.1.41`, `v0.1.42`, `v0.1.43`...)**, construindo sobre a base atual (`v0.1.38` + melhorias já no `git status`: TUI, `nativeBridge`, `syncClient`, Vitest, CI endurecido e zero `.unwrap()` em produção).

---

## Mapa de Ondas de Lançamento (`v0.1.39` → `v0.1.48`)

| Versão | Foco Principal | Features |
|---|---|---|
| **v0.1.39** | CLI Secrets (`pangolin run`), Merge de Backup Criptografado, Importadores (Bitwarden/1Password/KeePass) & Histórico de Senhas | #121, #122, #125, #131, #132, #133, #151 |
| **v0.1.40** | Extensão Pro (Auto-save, Auto-update, TOTP/Cartões/Identidades, Shadow DOM, Atalhos) | #141–#150 |
| **v0.1.41** | Desktop Pro (Anexos, Pastas Aninhadas, Busca Avançada, Ações em Lote, System Tray, Emergency Kit) | #152–#160 |
| **v0.1.42** | Criptografia Avançada & Memória (Argon2id adaptativo, Shamir, Keyfile UI, Duress, Auto-wipe, mlock) | #101–#110 |
| **v0.1.43** | Passkeys, WebAuthn & Hardware Keys (FIDO2, YubiKey, Biometria nativa macOS/Win/Linux) | #111–#120 |
| **v0.1.44** | CLI DevOps & Interoperabilidade Completa (SSH/GPG Agent, `diff`, `doctor`, Machine Accounts, KDBX/Apple/Dashlane) | #123–#130, #134–#140 |
| **v0.1.45** | Mobile Nativo (Android BiometricPrompt/Inline IME, iOS AutoFill/Face ID, QR Camera, Widgets) | #161–#170 |
| **v0.1.46** | Sync Real-Time & Self-Hosting Escala (WebSockets/SSE, LAN Sync P2P, S3/WebDAV, PostgreSQL, Prometheus) | #171–#180 |
| **v0.1.47** | Equipes, Compartilhamento & Governança (Collections X25519, Send Pro, Emergency Access, SCIM/OIDC) | #181–#190 |
| **v0.1.48** | Privacidade Avançada, Ecossistema & Hardening (Aliases, HIBP Background, Launchers, JetBrains, SBOM, Fuzzing) | #191–#200 |

---

## Pilar 1 — Criptografia, Zero-Knowledge & Memória (#101–#110)

- **#101** Benchmark adaptativo de Argon2id na criação do cofre (calibra memória/iterações para ~500ms no dispositivo).
- **#102** Recuperação distribuída via **Shamir's Secret Sharing** (M-de-N fragmentos da `RecoveryKey`).
- **#103** Suporte completo a **Keyfile + Senha Mestre** na UI Desktop e no CLI (`--keyfile`).
- **#104** **Duress Password** (senha de coação que abre um cofre chamariz convincente).
- **#105** **Auto-wipe / cooldown progressivo** após N tentativas consecutivas falhas de desbloqueio.
- **#106** Rotação completa da `VaultKey` (re-criptografia atômica de todos os itens + sync seguro).
- **#107** Assinatura **Ed25519** em backups exportados para detectar adulteração antes da importação.
- **#108** Verificação de integridade do cofre via **Merkle Tree** (detecção rápida de divergência no sync).
- **#109** **Post-Quantum Hybrid Key Wrapping** (ML-KEM-768 + X25519) para envelopes de cofre e Send.
- **#110** Bloqueio efetivo de páginas de memória (`mlock` / `VirtualLock`) para chaves ativas no `vault-daemon` e CLI.

---

## Pilar 2 — Passkeys, WebAuthn & Hardware Keys (#111–#120)

- **#111** Armazenamento nativo de **Passkeys** (credenciais FIDO2/WebAuthn) como novo tipo de item no `vault-core`.
- **#112** Interceptação de `navigator.credentials.create/get` na extensão para criar e usar Passkeys.
- **#113** Sincronização E2E de Passkeys entre Desktop, Extensão e Mobile.
- **#114** Desbloqueio com **YubiKey HMAC-SHA1 Challenge-Response** via USB HID.
- **#115** Desbloqueio com **FIDO2 PRF extension** (chaves de segurança modernas sem senha mestre).
- **#116** Biometria nativa macOS (**Touch ID** via LocalAuthentication + Keychain).
- **#117** Biometria nativa Windows (**Windows Hello** via WinRT UserConsentVerifier).
- **#118** Biometria nativa Linux (**fprintd / Polkit** via D-Bus).
- **#119** Pareamento seguro de dispositivos via **QR Code** (troca de chaves X25519 sem digitar senha).
- **#120** Aprovação de login *passwordless* em um novo dispositivo via notificação no Desktop/Mobile já autenticado.

---

## Pilar 3 — CLI, TUI & DevOps Secrets (#121–#130)

- **#121** `pangolin run` com resolução real de referências `pangolin://<item>/<field>` em variáveis de ambiente (em memória, sem `.env` em disco).
- **#122** `pangolin run --env-file .env.pangolin` para injetar templates de ambiente versionáveis no Git.
- **#123** `pangolin ssh-agent` completo servindo chaves Ed25519/RSA diretamente do cofre criptografado.
- **#124** `pangolin gpg-agent` / assinatura de commits Git usando chaves armazenadas no cofre.
- **#125** `pangolin item history <query>` para listar e restaurar versões anteriores de senhas.
- **#126** `pangolin diff <arquivo>` para comparar o cofre local com um backup ou snapshot remoto.
- **#127** `pangolin doctor` para diagnosticar permissões de arquivo, status do daemon, conectividade do sync e integridade do cofre.
- **#128** **Machine Accounts / Service Tokens** (somente leitura por escopo/tag) para pipelines CI/CD.
- **#129** Provider oficial **Terraform** (`terraform-provider-pangolin`) para leitura segura de segredos.
- **#130** Integração com **Kubernetes External Secrets Operator (ESO)** via webhook/API do `sync-server`.

---

## Pilar 4 — Migração, Importação & Interoperabilidade (#131–#140)

- **#131** Importação e merge de backup criptografado `VaultExportBundle` no Desktop e no CLI (`pangolin import encrypted`).
- **#132** Importador nativo **Bitwarden JSON** (plano e criptografado), preservando pastas, TOTP e URIs.
- **#133** Importador nativo **1Password** (`.1pux` e CSV) com preservação de seções e campos customizados.
- **#134** Importador nativo **KeePass `.kdbx` v3/v4** direto na UI Desktop e CLI.
- **#135** Importador **Chrome / Edge / Brave / Firefox CSV** com detecção automática de formato e deduplicação.
- **#136** Importador **Apple Passwords / Safari CSV** (incluindo `OTPAuth`).
- **#137** Importador **Dashlane / LastPass CSV**.
- **#138** Exportação seletiva filtrada por pasta, tag ou tipo de item.
- **#139** Assistente visual de **deduplicação** (mescla credenciais repetidas para o mesmo domínio/usuário).
- **#140** Exportação de **Relatório de Auditoria de Segurança** em PDF/HTML/JSON.

---

## Pilar 5 — Extensão de Navegador & Autofill Inteligente (#141–#150)

- **#141** Detecção automática de novos logins submetidos no navegador com prompt **"Salvar no Pangolin"**.
- **#142** Detecção de alteração de senha em formulários com prompt **"Atualizar credencial existente"**.
- **#143** Autofill automático de **TOTP** em campos `autocomplete="one-time-code"` + cópia automática pós-autofill.
- **#144** Autofill de **cartões de pagamento** (número, titular, validade, CVV).
- **#145** Autofill de **identidades e endereços** (nome, e-mail, telefone, CEP).
- **#146** Suporte a formulários dentro de **Shadow DOM** e iframes confiáveis de mesma origem.
- **#147** Bloqueio de autofill em formulários **HTTP não-criptografados** com alerta explícito de segurança.
- **#148** UI na extensão para configurar regras de matching por item (`exact`, `base_domain`, `regex`, `never`).
- **#149** Atalho global `Ctrl+Shift+L` / `Cmd+Shift+L` para autofill instantâneo sem abrir o popup.
- **#150** Menu de contexto (botão direito) para preencher usuário, senha, TOTP ou gerar nova senha no campo focado.

---

## Pilar 6 — Desktop App & Experiência do Usuário (#151–#160)

- **#151** Visualização e restauração do **Histórico de Senhas** diretamente no detalhe do item.
- **#152** **Anexos criptografados** na UI (upload, download e preview seguro de arquivos/chaves até 10 MB).
- **#153** **Pastas aninhadas** (árvore hierárquica) e cores personalizadas por tag.
- **#154** **Busca avançada com operadores** (`is:weak`, `is:reused`, `has:totp`, `tag:work`, `older:90d`).
- **#155** **Ações em lote** (selecionar múltiplos itens para mover pasta, aplicar tag, deletar ou restaurar).
- **#156** **System Tray / Menu Bar** com busca rápida, cópia de TOTP e bloqueio em 1 clique.
- **#157** **Auto-Type global** (simulação de teclado OS-level para apps desktop nativos, jogos e terminais).
- **#158** **Travel Mode** (oculta temporariamente cofres/tags sensíveis ao viajar e restaura depois).
- **#159** Geração de **Emergency Kit em PDF** imprimível (com QR Code da Recovery Key e instruções).
- **#160** Onboarding guiado com avaliador de força de Senha Mestre (dicionário de senhas vazadas + entropia).

---

## Pilar 7 — Mobile (Android & iOS) (#161–#170)

- **#161** Desbloqueio biométrico Android (**BiometricPrompt** + chave protegida no **Android Keystore**).
- **#162** Auto-save de novas credenciais no `PangolinAutofillService` (fluxo `onSaveRequest`).
- **#163** **Inline Autofill Suggestions** no teclado Android (IME API 30+).
- **#164** App **iOS** com `ASCredentialProviderViewController` para AutoFill nativo do sistema.
- **#165** **Face ID / Touch ID** no iOS com chave protegida no Secure Enclave.
- **#166** Leitor de **QR Code TOTP** usando câmera nativa no Android/iOS.
- **#167** **Widget** de tela inicial para códigos TOTP favoritos (com proteção biométrica opcional).
- **#168** Bloqueio automático configurável ao enviar o app para segundo plano.
- **#169** Sincronização periódica em segundo plano (`WorkManager` no Android / `BGAppRefreshTask` no iOS).
- **#170** Alerta de segurança para dispositivos com root/jailbreak + alternância de proteção de tela (`FLAG_SECURE`).

---

## Pilar 8 — Sync Server, Offline-First & Self-Hosting (#171–#180)

- **#171** Notificações de sincronização em tempo real via **WebSockets / SSE**.
- **#172** **LAN Sync P2P** via mDNS (sincronização direta entre Desktop e Mobile na mesma rede Wi-Fi sem servidor).
- **#173** Backends de armazenamento **WebDAV, S3, Google Drive e Dropbox** (blob 100% criptografado no cliente).
- **#174** Suporte a **PostgreSQL** no `sync-server` além de SQLite para implantações multi-usuário.
- **#175** Rate limiting adaptativo e bloqueio temporário anti-brute-force por IP e por conta.
- **#176** Observabilidade: endpoint `/metrics` (**Prometheus**) e `/healthz` detalhado.
- **#177** CLI administrativo do `sync-server` para gestão de contas, cotas e revogação de sessões.
- **#178** **Snapshots / Time-Travel Recovery** de itens no servidor (restaurar estado de dias atrás).
- **#179** Fila de sincronização offline persistente com retry exponencial e indicador visual de pendências.
- **#180** Modo **somente-leitura** para dispositivos secundários ou estações compartilhadas.

---

## Pilar 9 — Equipes, Compartilhamento & Governança (#181–#190)

- **#181** **Cofres Compartilhados (Collections)** com envelopamento assimétrico X25519 por membro.
- **#182** Rotação automática da chave da Collection ao remover um membro da equipe.
- **#183** **Pangolin Send** com senha adicional, limite máximo de visualizações e autodestruição.
- **#184** **Pangolin Send para arquivos** criptografados de ponta a ponta.
- **#185** **Emergency Access** (contato de confiança solicita acesso e recebe após período de espera configurável se não houver rejeição).
- **#186** Políticas de senha obrigatórias por organização (entropia mínima, comprimento, 2FA obrigatório).
- **#187** **Log de auditoria imutável** (encadeado por hash SHA-256) para eventos de equipe.
- **#188** Provisionamento de usuários e grupos via **SCIM 2.0** ao vivo.
- **#189** Login federado **SSO (OIDC / SAML)** mantendo a arquitetura Zero-Knowledge da Senha Mestre.
- **#190** Painel de **Dispositivos Conectados** com revogação remota de sessão em tempo real.

---

## Pilar 10 — Privacidade, Monitoramento & Ecossistema (#191–#200)

- **#191** Geração ao vivo de **aliases de e-mail** (SimpleLogin, Addy.io, DuckDuckGo Email) direto na extensão e desktop.
- **#192** Monitoramento periódico local de vazamentos (**HIBP k-anonymity** em background com alerta discreto).
- **#193** Diretório offline de sites com suporte a **2FA / Passkeys** (`2fa.directory`) integrado à auditoria.
- **#194** Detector avançado de **phishing por homógrafos IDN/Punycode** na extensão de navegador.
- **#195** Integração com launchers rápidos (**Raycast**, **Rofi**, **Wofi**, **Albert**).
- **#196** Extensão **VS Code** com injeção segura de segredos no terminal integrado e mascaramento de `.env`.
- **#197** Plugin **JetBrains** (IntelliJ, PyCharm, WebStorm, RustRover) conectado ao `vault-daemon`.
- **#198** Integração de **cartões virtuais mascarados** via webhook/API de provedor.
- **#199** **Reproducible Builds + SBOM (CycloneDX)** automatizados no workflow de release.
- **#200** **Fuzzing contínuo (`cargo-fuzz`)** nos parsers críticos (`vault-core`: KDBX, CSV, `otpauth://`, envelopes AEAD) + `security.txt`.

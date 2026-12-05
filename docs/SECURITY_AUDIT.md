# Auditoria de Segurança & Code Review — Pangolin v0.1.47

Este documento apresenta a revisão técnica de segurança do **Pangolin Zero-Knowledge Vault** frente aos 7 requisitos essenciais de um gerenciador de senhas moderno, atualizada para a versão **v0.1.47** (consulte também [docs/sync-auth.md](sync-auth.md), [docs/threat-model.md](threat-model.md) e [docs/ROADMAP_200.md](ROADMAP_200.md)).

## Resumo Executivo

| # | Requisito Essencial | Status | Observações |
|---|---------------------|--------|-------------|
| 1 | Arquitetura Zero-Knowledge | **Atendido** | Toda criptografia/descriptografia ocorre localmente em `vault-core` (Rust) e `vault-wasm`. O `sync-server` armazena apenas ciphertexts e o registro OPAQUE. |
| 2 | Criptografia Forte & KDF Moderna | **Atendido** | **XChaCha20-Poly1305** (AEAD com nonce aleatório via `OsRng` e AAD) + **Argon2id** (`64 MiB`, `3` iterações, `4` threads no desktop) + **HKDF-SHA256** com separação de domínio. |
| 3 | Autenticação & MFA Resistente a Phishing | **Atendido (OPAQUE + TOTP) / Parcial (FIDO2)** | Autenticação de sincronização migrada para **OPAQUE (`opaque-ke` 4.0.1)** na `v0.1.38` (sem *pass-the-hash*) + **TOTP (RFC 6238)** em `vault-core` e `sync-server`. **FIDO2/WebAuthn** previsto no roadmap (`v0.2.0`). |
| 4 | Auditorias Independentes & Transparência | **Em progresso** | Código 100% open-source sob licença **MIT**, `SECURITY.md` e `docs/threat-model.md` publicados. Auditoria externa independente recomendada antes de produção em larga escala. |
| 5 | Autofill com Verificação de Domínio | **Atendido** | `matchOrigin` e `detectPhishingRisk` (distância de Levenshtein + detecção de spoof de tokens) validam o domínio exato antes do preenchimento. |
| 6 | Higiene de Memória & Bloqueio Rápido | **Atendido** | `zeroize` + `ZeroizeOnDrop` em todas as chaves (`MasterKey`, `AuthKey`, `MEK`, `VaultKey`), `Debug` redigido, limpeza automática de clipboard em **20s**, bloqueio automático por inatividade (**5 min**) e `Ctrl+L`. |
| 7 | Recuperação sem Porta dos Fundos | **Parcial** | Nenhuma porta dos fundos ou reset de senha pelo servidor. Backup JSON criptografado local já disponível; **Chave de Recuperação local (256-bit)** e acesso de emergência previstos para `v0.2.0`. |

---

## Achados de Code Review & Remediações Aplicadas

### 1. [ALTA — Corrigido] CSP permissivo e `devtools: true` no Tauri
- **Local**: `apps/desktop-app/src-tauri/tauri.conf.json`
- **Problema**: O CSP anterior permitia `default-src * 'unsafe-inline' 'unsafe-eval'` e mantinha `devtools: true` na configuração padrão.
- **Correção**: CSP restringido para `default-src 'self'; script-src 'self'; ...` e `devtools: true` removido da configuração de produção.

### 2. [MÉDIA — Corrigido] Ausência de Auto-Lock por inatividade na UI Desktop
- **Local**: `apps/desktop-app/src/App.tsx`
- **Problema**: O cofre desktop permanecia desbloqueado indefinidamente se o usuário se afastasse sem pressionar `Ctrl+L`.
- **Correção**: Implementado temporizador de inatividade de 5 minutos que invoca `lock_vault_cmd` (zerando `vault_key` na memória Rust) e limpa o estado sensível no React.

### 3. [MÉDIA — Corrigido] Código legado não utilizado (`apps/desktop-app/ui/`)
- **Local**: `apps/desktop-app/ui/`
- **Problema**: Diretório legado com protótipo HTML/JS antigo e botões de debug ainda presente no repositório.
- **Correção**: Removido completamente; o app utiliza exclusivamente o bundle auditável gerado em `apps/desktop-app/dist/`.

### 4. [MÉDIA — Corrigido na v0.1.38] Protocolo de Prova de Autenticação no `sync-server`
- **Local**: `crates/sync-server/src/opaque_auth.rs` e `crates/vault-core/src/auth.rs`
- **Problema anterior**: A prova baseada em hash (`verify_zk_challenge_proof`) expunha a camada de sessão a *pass-the-hash* caso o `stored_verifier` vazasse do banco.
- **Correção**: Autenticação migrada para **OPAQUE (`opaque-ke` 4.0.1)** com configuração privada do servidor (`PANGOLIN_OPAQUE_SETUP`) mantida fora do SQLite, desafios de uso único com TTL de 2 minutos e suporte a reinscrição segura de contas legadas. Consulte [docs/sync-auth.md](sync-auth.md).

### 5. [BAIXA — Roadmap v0.2.0] FIDO2/WebAuthn & Chave de Recuperação Local
- **Recomendação**: Adicionar suporte a chaves de segurança físicas (**FIDO2/WebAuthn**) como segundo fator resistente a phishing e geração de **Chave de Recuperação 256-bit** local (envelopando a `VaultKey` sem conhecimento do servidor).

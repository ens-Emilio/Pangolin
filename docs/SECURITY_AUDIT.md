# Auditoria de Segurança & Code Review — Pangolin v0.1.0

Esta revisão histórica descreve a versão v0.1.0. Consulte [a configuração atual da autenticação](sync-auth.md) para versões que usam OPAQUE.

Este documento apresenta a revisão técnica de segurança do **Pangolin Zero-Knowledge Vault** frente aos 7 requisitos essenciais de um gerenciador de senhas moderno.

## Resumo Executivo

| # | Requisito Essencial | Status | Observações |
|---|---------------------|--------|-------------|
| 1 | Arquitetura Zero-Knowledge | **Atendido** | Toda criptografia/descriptografia ocorre localmente em `vault-core` (Rust) e `vault-wasm`. O `sync-server` armazena apenas ciphertexts e `auth_verifier`. |
| 2 | Criptografia Forte & KDF Moderna | **Atendido** | **XChaCha20-Poly1305** (AEAD com nonce aleatório via `OsRng` e AAD) + **Argon2id** (`64 MiB`, `3` iterações, `4` threads no desktop) + **HKDF-SHA256** com separação de domínio. |
| 3 | MFA Resistente a Phishing | **Parcial** | **TOTP (RFC 6238)** implementado em `vault-core` e `sync-server` (sem dependência de SMS). **FIDO2/WebAuthn** previsto no roadmap (`v0.2.0`). |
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

### 4. [MÉDIA — Roadmap v0.2.0] Protocolo de Prova de Autenticação no `sync-server`
- **Local**: `crates/sync-server/src/auth.rs` (`verify_zk_challenge_proof`)
- **Análise**: A prova atual calcula `SHA256("pangolin-proof-v1:" || stored_verifier || ":" || nonce)`. Embora o servidor nunca conheça `MasterKey` ou `VaultKey` (o cofre continua indecifrável mesmo em caso de vazamento do banco), um invasor com acesso ao `stored_verifier` poderia forjar provas de login (*pass-the-hash* na camada de sessão).
- **Recomendação**: Migrar a autenticação do `sync-server` para **OPAQUE** ou **SRP-6a** na `v0.2.0`.

### 5. [BAIXA — Roadmap v0.2.0] FIDO2/WebAuthn & Chave de Recuperação Local
- **Recomendação**: Adicionar suporte a chaves de segurança físicas (**FIDO2/WebAuthn**) como segundo fator resistente a phishing e geração de **Chave de Recuperação 256-bit** local (envelopando a `VaultKey` sem conhecimento do servidor).

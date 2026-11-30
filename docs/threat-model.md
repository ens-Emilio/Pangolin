# Modelo de Ameaças e Requisitos de Segurança — Pangolin

## 1. Princípio Zero-Knowledge
- A **Senha Mestre** e a **Vault Key** nunca saem dos dispositivos do usuário em texto claro e nunca são enviadas ao `sync-server`.
- O `sync-server` armazena exclusivamente:
  - Identificadores opacos de conta e de itens (`UUID`).
  - Parâmetros públicos do KDF (`salt`, `memory_kib`, `iterations`, `parallelism`).
  - Registro de autenticação OPAQUE. A configuração privada do protocolo fica fora do banco.
  - Blobs criptografados com AEAD (`XChaCha20-Poly1305`), revisões, timestamps e marcadores `deleted` (tombstones).

## 2. Hierarquia de Chaves
1. **Master Key (`32 bytes`)**: Derivada da senha mestre + `salt` único de 16 bytes via **Argon2id**.
2. **HKDF-SHA256**:
   - `AuthKey` (`info = "pangolin-auth-key-v1"`): reservada para compatibilidade com formatos anteriores. A autenticação do servidor usa OPAQUE.
   - `MasterEncryptionKey` (`info = "pangolin-mek-v1"`): usada exclusivamente para cifrar/decifrar a `VaultKey`.
3. **Vault Key (`32 bytes` aleatórios)**: Chave efetiva que cifra cada item individualmente. Permite rotacionar a senha mestre recriptografando apenas o envelope da `VaultKey`.

### Perfis Mínimos de Argon2id
| Ambiente | Memória (`m`) | Iterações (`t`) | Paralelismo (`p`) | Observação |
| :--- | :--- | :--- | :--- | :--- |
| **Desktop / Daemon** | `65536 KiB` (64 MiB) | `3` | `4` | Padrão recomendado OWASP |
| **Browser / WASM** | `19456 KiB` (19 MiB) | `2` | `1` | Compatível com limite de memória linear em Service Workers / Offscreen |
| **Testes Unitários** | `1024 KiB` (1 MiB) | `1` | `1` | Apenas para execução rápida de CI/testes |

## 3. Formato de Criptografia de Itens e AAD
- Cada registro usa **XChaCha20-Poly1305** com nonce aleatório de **24 bytes (192 bits)** gerado por CSPRNG (`OsRng`).
- **Additional Authenticated Data (AAD)**: `pangolin:item:v<schema_version>:<item_id>:<revision>:<updated_at_ms>` autentica o vínculo do conteúdo à identidade e à versão do item. Detecção de rollback exige comparar com uma versão confiável persistida pelo cliente.

## 4. Ciclo de Vida na Memória (RAM)
- Todas as estruturas com material sensível (`SecretBytes`, `MasterKey`, `AuthKey`, `MasterEncryptionKey`, `VaultKey`, senhas em texto claro) implementam `Zeroize` e `ZeroizeOnDrop`.
- Ao bloquear o cofre (`lock()`), o estado descriptografado é descartado imediatamente, zerando os buffers antes da liberação.
- No `vault-daemon`, o bloqueio ocorre automaticamente por inatividade e o clipboard é limpo após intervalo configurável (padrão: 20 segundos).

## 5. Isolamento no Navegador (Extensões)
- O módulo `vault-wasm` roda **exclusivamente** no Background Service Worker (Chromium MV3) ou Background Script (Firefox), nunca em páginas web.
- O popup recebe metadados da origem exata da aba. O background verifica a aba e a origem novamente quando o usuário escolhe preencher, e injeta apenas os campos selecionados. A chave do cofre fica no WASM.
- CSP estrita: `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`.

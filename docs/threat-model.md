# Modelo de Ameaças e Requisitos de Segurança — Pangolin

## 1. Princípio Zero-Knowledge
- A **Senha Mestre** e a **Vault Key** nunca saem dos dispositivos do usuário em texto claro e nunca são enviadas ao `sync-server`.
- O `sync-server` armazena exclusivamente:
  - Identificadores opacos de conta e de itens (`UUID`).
  - Parâmetros públicos do KDF (`salt`, `memory_kib`, `iterations`, `parallelism`).
  - Verificador de autenticação derivado da `AuthKey` (nunca da `MasterEncryptionKey`).
  - Blobs criptografados com AEAD (`XChaCha20-Poly1305`), revisões, timestamps e marcadores `deleted` (tombstones).

## 2. Hierarquia de Chaves
1. **Master Key (`32 bytes`)**: Derivada da senha mestre + `salt` único de 16 bytes via **Argon2id**.
2. **HKDF-SHA256**:
   - `AuthKey` (`info = "pangolin-auth-key-v1"`): usada apenas para prova de conhecimento (desafio-resposta HMAC-SHA256) junto ao servidor.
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
- **Additional Authenticated Data (AAD)**: `pangolin:v1:<item_id>:<revision>:<updated_at>` — impede que um servidor malicioso troque blobs entre itens, faça rollback de revisão ou adultere metadados de versão.

## 4. Ciclo de Vida na Memória (RAM)
- Todas as estruturas com material sensível (`SecretBytes`, `MasterKey`, `AuthKey`, `MasterEncryptionKey`, `VaultKey`, senhas em texto claro) implementam `Zeroize` e `ZeroizeOnDrop`.
- Ao bloquear o cofre (`lock()`), o estado descriptografado é descartado imediatamente, zerando os buffers antes da liberação.
- No `vault-daemon`, o bloqueio ocorre automaticamente por inatividade e o clipboard é limpo após intervalo configurável (padrão: 20 segundos).

## 5. Isolamento no Navegador (Extensões)
- O módulo `vault-wasm` roda **exclusivamente** no Background Service Worker (Chromium MV3) ou Background Script (Firefox), nunca em páginas web.
- Content Scripts nunca recebem a `VaultKey`; solicitam apenas metadados filtrados por origem estrita (`protocol + host + port`) e, sob ação do usuário, os campos específicos a preencher.
- CSP estrita: `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`.

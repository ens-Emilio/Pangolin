# Autenticação e sincronização

O Pangolin v0.1.38 introduz OPAQUE e o cursor incremental do servidor. Instalações anteriores precisam migrar as contas existentes e reiniciar seus cursores conforme as instruções abaixo.

O servidor exige `PANGOLIN_JWT_SECRET` com pelo menos 32 bytes aleatórios e `PANGOLIN_OPAQUE_SETUP` com a configuração privada e persistente do OPAQUE. Gere esses valores localmente, armazene-os no gerenciador de segredos usado pela implantação e evite registrar a saída dos comandos.

```bash
openssl rand -base64 32
cargo run --locked -p sync-server -- --generate-opaque-setup
```

Mantenha a configuração OPAQUE fora do banco SQLite e guarde uma cópia segura. As contas cadastradas com uma configuração precisam da mesma configuração para entrar. Rotacione imediatamente as chaves JWT padrão de instalações anteriores. Sessões anteriores à migração precisam autenticar novamente.

## Protocolo

Os clientes Rust podem usar `vault_core::auth::SyncAuthSuite`, com `opaque-ke` 4.0.1. Envie mensagens binárias serializadas em Base64 padrão.

- Para cadastrar, envie `email` e `request_b64` a `POST /api/v1/auth/register/start` e finalize localmente o registro com `response_b64`. Envie `email`, `upload_b64`, `salt_b64`, `kdf_params_json` e `wrapped_vault_key_json` a `POST /api/v1/auth/register`.
- Para entrar, envie `email` e `request_b64` a `POST /api/v1/auth/challenge`. Use `response_b64` para finalizar OPAQUE no cliente. Envie `challenge_id`, `finalization_b64` e, se habilitado, `totp_code` a `POST /api/v1/auth/login`. A resposta inclui token, salt, parâmetros do KDF e envelope da chave do cofre. Cada desafio dura dois minutos e serve para uma única tentativa. Se for necessário informar TOTP após a primeira tentativa, inicie um novo desafio.
- Para trocar o TOTP, obtenha o novo segredo em `POST /api/v1/auth/totp/setup` e informe o código do novo segredo como `code` em `POST /api/v1/auth/totp/enable`. Para contas com TOTP ativo, envie também `current_code` do fator atual. O fator antigo continua ativo até a confirmação.

## Contas existentes

O servidor preserva contas, dados sincronizados, envelope da chave e MFA. Para cada conta antiga, um operador que já confirmou a identidade do titular pode emitir um código de reinscrição de uso único. Execute no ambiente que tem acesso ao banco da implantação e ajuste `PANGOLIN_DB_PATH` conforme necessário.

```bash
cargo run --locked -p sync-server -- --issue-legacy-enrollment user@example.com
```

O código dura 15 minutos. Use a etapa normal de registro OPAQUE no cliente e envie o código como `enrollment_code` em `POST /api/v1/auth/register`, junto com `email` e `upload_b64`. Use a senha mestra que abre o cofre existente.

## Cursor incremental

Faça o primeiro pull com `GET /api/v1/sync?cursor=0` e persista `next_cursor` depois de aplicar o lote inteiro. Use esse valor no próximo pull. Na atualização de um cliente antigo, faça um pull completo para trocar do cursor antigo baseado em revisões para o cursor do servidor. Continue enviando a revisão individual de cada item no push.

# Pangolin — Zero-Knowledge Password Manager (`v0.1.47`)

**Português (BR)** · [English](README.en.md) · [Español](README.es.md)

Monorepo open-source em **Rust + TypeScript** para um gerenciador de senhas **Zero-Knowledge** multiplataforma com núcleo criptográfico compartilhado, aplicativo desktop Tauri v2, extensão de navegador, daemon local e servidor de sincronização.

## Principais Recursos

- **Privacidade Local (Zero-Knowledge)**: Suas senhas são cifradas no seu dispositivo antes de saírem pela rede — o servidor recebe apenas dados cifrados e nunca tem acesso às suas credenciais.
- **Higiene de Memória e Bloqueio Rápido**:
  - Limpeza automática da área de transferência após **20 segundos**, com opção de limpar imediatamente.
  - Bloqueio automático por inatividade (**5 minutos**) e atalho rápido **`Ctrl+L`**.
  - Proteção contra *core dumps* no daemon local (`PR_SET_DUMPABLE = 0` no Linux).
- **Interface Monocromática (Black / White) e Temas**:
  - Ícone SVG exclusivo de pangolim enrolado.
  - Paleta **Black** (padrão) e **White** com alternância instantânea e área dedicada de temas.
- **Ferramentas Integradas**: Gerador de senhas fortes com medidor de entropia, TOTP (RFC 6238) em tempo real, auditoria de senhas fracas ou reutilizadas, importação de outros gerenciadores (Bitwarden, KeePass, 1Password, Chrome/CSV) e Kit de Emergência imprimível.

<details>
<summary>Ver detalhes criptográficos</summary>

- **Argon2id** (`64 MiB`, `3` iterações, `4` threads no desktop) para derivação da chave mestra.
- **HKDF-SHA256** com separação de domínio entre `AuthKey` e `MasterEncryptionKey`.
- **XChaCha20-Poly1305** (AEAD) com nonces aleatórios via `OsRng` e AAD autenticado.
- **OPAQUE (PAKE)** para autenticação no `sync-server` sem trafegar a senha ou seu hash.
- **Zeroização de Memória (`zeroize`)**: chaves sensíveis limpas automaticamente ao sair de escopo (`ZeroizeOnDrop`).

</details>

## Estrutura do Workspace

- `crates/vault-core` — Núcleo criptográfico puro (Argon2id, HKDF-SHA256, XChaCha20-Poly1305, TOTP RFC 6238, CSPRNG, auditoria, `zeroize`).
- `crates/vault-wasm` — Ponte WebAssembly (`wasm-bindgen`) para navegadores.
- `crates/vault-daemon` — Daemon local para sessão em memória, autolock, clipboard e Native Messaging.
- `crates/sync-server` — Servidor Axum + SQLite para autenticação Zero-Knowledge e sincronização offline-first.
- `apps/desktop-app` — Aplicativo desktop **Tauri v2** + **React 19** + **Tailwind CSS v4**.
- `apps/browser-extension` — Extensão de navegador para Chromium, Firefox e Safari. Abre backups criptografados via WASM e verifica a origem antes de preencher.
- `apps/desktop-app/src-tauri/gen/android` — Aplicativo Android com cofre nativo e serviço de preenchimento.

## Comandos Principais

A [documentação de autenticação e sincronização](docs/sync-auth.md) descreve a configuração do servidor e a migração de contas e cursores anteriores.

O helper `pangolin git-credential` exige `PANGOLIN_GIT_ORIGIN` com a URL autorizada para `PANGOLIN_GIT_TOKEN`. Quando a URL inclui o caminho de um repositório, habilite `credential.useHttpPath` no Git para que o helper receba esse caminho.

O modo `vault-daemon --native-messaging` carrega o arquivo apontado por `PANGOLIN_VAULT_PATH` após receber uma solicitação `unlock` com a senha mestra pelo protocolo Native Messaging. Em seguida, o cliente pode listar logins, solicitar o preenchimento por origem e bloquear a sessão. A extensão distribuída usa o cofre local em WASM.

### Aplicativo Desktop (Tauri v2)
```bash
# Instalar dependências do frontend
cd apps/desktop-app && pnpm install

# Iniciar em modo desenvolvimento (janela desktop com hot-reload)
cargo tauri dev

# Gerar build de produção (executável/pacote)
cargo tauri build

# Pré-visualizar apenas a UI no navegador (http://localhost:1420)
pnpm dev
```

### Rust Workspace, Daemon & Servidor
```bash
# Executar todos os testes do workspace Rust
cargo test --workspace

# Iniciar após configurar os segredos descritos no guia de sincronização
cargo run -p sync-server

# Iniciar daemon local
cargo run -p vault-daemon
```

### Extensão de Navegador
```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd apps/browser-extension && pnpm install --frozen-lockfile && pnpm build
```

## Segurança & Documentação

- [Auditoria de Segurança & Code Review](docs/SECURITY_AUDIT.md)
- [Modelo de Ameaças](docs/threat-model.md)
- [Configuração e migração do servidor](docs/sync-auth.md)
- [Build e preenchimento no Android](docs/MOBILE.md)
- [Política de Segurança](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Licença

Distribuído sob a licença **MIT**. Consulte o arquivo [LICENSE](LICENSE) para mais detalhes.

# Pangolin — Zero-Knowledge Password Manager (`v0.1.37`)

**Português (BR)** · [English](README.en.md) · [Español](README.es.md)

Monorepo open-source em **Rust + TypeScript** para um gerenciador de senhas **Zero-Knowledge** multiplataforma com núcleo criptográfico compartilhado, aplicativo desktop Tauri v2, extensão de navegador, daemon local e servidor de sincronização.

## Principais Recursos

- **Arquitetura Zero-Knowledge**: Toda a criptografia e descriptografia ocorre localmente no dispositivo antes de qualquer exportação ou sincronização.
- **Criptografia Moderna (`vault-core`)**:
  - **Argon2id** (`64 MiB`, `3` iterações, `4` threads no desktop) para derivação da chave mestra.
  - **HKDF-SHA256** com separação de domínio entre `AuthKey` e `MasterEncryptionKey`.
  - **XChaCha20-Poly1305** (AEAD) com nonces aleatórios via `OsRng` e AAD autenticado.
  - **Zeroização de Memória (`zeroize`)**: chaves sensíveis limpas automaticamente ao sair de escopo (`ZeroizeOnDrop`).
- **Higiene de Memória & Bloqueio Rápido**:
  - Limpeza automática da área de transferência após **20 segundos**.
  - Bloqueio automático por inatividade (**5 minutos**) e atalho rápido **`Ctrl+L`**.
- **Interface Monocromática (Black or White) + Área de Temas**:
  - Ícone SVG exclusivo de pangolim enrolado.
  - Paleta **Black** (padrão) e **White** com alternância instantânea.
  - Área dedicada de **Temas Personalizados** pronta para expansão futura.
- **Ferramentas Integradas**: Gerador CSPRNG com medidor de entropia em bits, TOTP (RFC 6238) em tempo real, auditoria de senhas fracas/reutilizadas e exportação de backup JSON criptografado.

## Estrutura do Workspace

- `crates/vault-core` — Núcleo criptográfico puro (Argon2id, HKDF-SHA256, XChaCha20-Poly1305, TOTP RFC 6238, CSPRNG, auditoria, `zeroize`).
- `crates/vault-wasm` — Ponte WebAssembly (`wasm-bindgen`) para navegadores.
- `crates/vault-daemon` — Daemon local para sessão em memória, autolock, clipboard e Native Messaging.
- `crates/sync-server` — Servidor Axum + SQLite para autenticação Zero-Knowledge e sincronização offline-first.
- `apps/desktop-app` — Aplicativo desktop **Tauri v2** + **React 19** + **Tailwind CSS v4**.
- `apps/browser-extension` — Extensão de navegador TypeScript para **Chromium (MV3)** e **Firefox** com verificação de domínio contra phishing.

## Comandos Principais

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

# Iniciar servidor de sincronização
cargo run -p sync-server

# Iniciar daemon local
cargo run -p vault-daemon
```

### Extensão de Navegador
```bash
cd apps/browser-extension && pnpm install && pnpm build
```

## Segurança & Documentação

- [Auditoria de Segurança & Code Review](docs/SECURITY_AUDIT.md)
- [Modelo de Ameaças](docs/threat-model.md)
- [Política de Segurança](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Licença

Distribuído sob a licença **MIT**. Consulte o arquivo [LICENSE](LICENSE) para mais detalhes.

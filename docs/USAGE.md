# Guia de Execução — Pangolin

Todos os clientes locais (Desktop, Android e CLI/TUI) compartilham o mesmo arquivo de cofre criptografado:
- **Linux**: `~/.local/share/org.pangolin.vault/vault.pangolin.json`
- **Customizado**: defina `PANGOLIN_VAULT=/caminho/vault.pangolin.json` ou passe `--vault <caminho>` no CLI.

---

## 1. CLI com TUI interativa (Terminal)

### Executar direto pelo Cargo
```bash
# Abre a interface interativa (TUI) por padrão
cargo run -p pangolin-cli

# Ou explicitamente no modo TUI com cofre customizado
cargo run -p pangolin-cli -- tui --vault /caminho/vault.pangolin.json
```

### Instalar o binário `pangolin` no sistema
```bash
cargo install --path crates/pangolin-cli

# Depois basta rodar:
pangolin
```

### Modo subcomandos (scripts, automação e CI)
```bash
# Status e ciclo de vida do cofre
pangolin vault status
pangolin vault init
pangolin vault change-password
pangolin vault recover --recovery-key "<CHAVE>"
pangolin vault reset --force

# Itens (login, note, card, totp)
pangolin item list --json
pangolin item get "GitHub" --field password
pangolin item get "GitHub" --field totp
pangolin item add login --title "GitHub" --username "dev" --url "https://github.com"
pangolin item update "GitHub" --password "NovaSenhaForte!2026"
pangolin item delete "GitHub"

# Lixeira
pangolin trash list
pangolin trash restore "GitHub"
pangolin trash empty

# Saúde das senhas, gerador e utilitários
pangolin audit
pangolin gen 24
pangolin passphrase 6
pangolin totp --item "GitHub"
pangolin hibp "minha-senha"

# Backup, exportação e importação
pangolin export encrypted --output backup.json
pangolin export csv --output logins.csv
pangolin export k8s my-secret DB_PASS "valor"
pangolin export tfvars db_pass "valor"
pangolin import csv logins.csv
pangolin backup create --max 5

# Integrações Dev & Shell
pangolin run -- npm test
pangolin git-credential get
pangolin completions bash   # ou zsh | fish
```

> **Dica para scripts**: defina `PANGOLIN_MASTER_PASSWORD` no ambiente para evitar o prompt interativo e adicione `--json` em qualquer comando para saída estruturada.

---

## 2. App Desktop (Tauri v2 + React + Vite)

```bash
cd apps/desktop-app

# Instalar dependências (primeira vez)
npm install

# Rodar o app Desktop completo (janela nativa Tauri + hot reload)
npm run tauri dev

# Build de produção do app Desktop
npm run tauri build

# Apenas frontend web (preview no navegador em http://localhost:1420)
npm run dev

# Verificar TypeScript + build do frontend
npm run build
```

---

## 3. App Android (Tauri v2 Mobile)

Consulte também [MOBILE.md](MOBILE.md).

```bash
cd apps/desktop-app
npm run tauri android dev
npm run tauri android build
```

---

## 4. Servidor de Sincronização (`sync-server`) & Daemon (`vault-daemon`)

```bash
# Rodar o servidor de sincronização OPAQUE localmente
cargo run -p sync-server

# Rodar com Docker Compose
docker compose up --build

# Rodar o daemon local (Native Messaging / SSH Agent / IPC)
cargo run -p vault-daemon
```

---

## 5. Testes

```bash
# Testar apenas o CLI/TUI
cargo test -p pangolin-cli

# Testar todo o workspace Rust
cargo test --workspace
```

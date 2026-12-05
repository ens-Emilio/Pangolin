# Publicação na Loja (Chrome Web Store, Firefox AMO, Safari)

## Empacotar para envio
```bash
cd apps/browser-extension
npm run package
```
Os arquivos prontos para upload são gerados em `dist/`:
- `pangolin-extension-chrome-v0.1.38.zip` (Chrome Web Store / Edge Add-ons)
- `pangolin-extension-firefox-v0.1.38.zip` (Firefox Add-ons / AMO)
- `pangolin-extension-safari-v0.1.38.zip` (conversão via `xcrun safari-web-extension-converter`)

## Justificativa de permissões (Chrome Web Store)
- `storage`: armazena localmente o cofre criptografado (zero-knowledge), cursor e URL do servidor de sincronização.
- `activeTab`: lê a origem da aba ativa apenas quando o usuário abre o popup para filtrar credenciais compatíveis.
- `scripting`: injeta o preenchimento de login sob demanda somente após clique explícito do usuário, validando `location.origin` e `form.action`.
- `clipboardWrite`: copia códigos TOTP quando o usuário clica em "Copiar TOTP".
- `optional_permissions: ["nativeMessaging"]`: solicitada apenas se o usuário ativar o modo **Daemon Desktop** (`org.pangolin.vault`).
- `optional_host_permissions`: solicitada apenas para a origem do `sync-server` configurado pelo usuário.

## Native Messaging Host (`org.pangolin.vault`)
Para usar o modo **Daemon Desktop**, registre o manifesto nativo `org.pangolin.vault.json` apontando para o binário `vault-daemon`:
```json
{
  "name": "org.pangolin.vault",
  "description": "Pangolin Vault Daemon Native Messaging Host",
  "path": "/usr/local/bin/vault-daemon",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://<EXTENSION_ID>/"
  ]
}
```
Locais padrão no Linux:
- Chrome/Chromium: `~/.config/google-chrome/NativeMessagingHosts/org.pangolin.vault.json`
- Firefox (`allowed_extensions: ["pangolin@pangolin.org"]`): `~/.mozilla/native-messaging-hosts/org.pangolin.vault.json`

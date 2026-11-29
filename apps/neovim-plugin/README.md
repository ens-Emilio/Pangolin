# Pangolin Neovim Plugin (#80)

Integra o `pangolin-cli` ao Neovim com os comandos `:PangolinGen`, `:PangolinPassphrase` e `:PangolinTotp`.

## Instalação (`lazy.nvim`)

```lua
{
  dir = "/caminho/para/Pangolin/apps/neovim-plugin",
  config = function()
    require("pangolin").setup()
  end,
}
```

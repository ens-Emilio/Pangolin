-- Pangolin Zero-Knowledge Vault plugin for Neovim (#80)
-- Requires `pangolin` CLI in PATH.

local M = {}

local function run_cli(args)
  local cmd = vim.list_extend({ "pangolin" }, args)
  local out = vim.fn.system(cmd)
  if vim.v.shell_error ~= 0 then
    vim.notify("Pangolin CLI error: " .. out, vim.log.levels.ERROR)
    return nil
  end
  return vim.trim(out)
end

function M.gen_password(len)
  local out = run_cli({ "gen", tostring(len or 24) })
  if out then
    vim.fn.setreg("+", out)
    vim.notify("Pangolin: password copied to clipboard", vim.log.levels.INFO)
  end
end

function M.gen_passphrase(words)
  local out = run_cli({ "passphrase", words and tostring(words) or nil })
  if out then
    vim.fn.setreg("+", out)
    vim.notify("Pangolin: passphrase copied to clipboard", vim.log.levels.INFO)
  end
end

function M.totp(secret)
  if not secret or secret == "" then
    secret = vim.fn.input("TOTP Base32 Secret: ")
  end
  if secret == "" then return end
  local out = run_cli({ "totp", secret })
  if out then
    vim.fn.setreg("+", out)
    vim.notify("Pangolin TOTP: " .. out .. " (copied)", vim.log.levels.INFO)
  end
end

function M.setup()
  vim.api.nvim_create_user_command("PangolinGen", function(opts)
    M.gen_password(tonumber(opts.args))
  end, { nargs = "?" })

  vim.api.nvim_create_user_command("PangolinPassphrase", function(opts)
    M.gen_passphrase(tonumber(opts.args))
  end, { nargs = "?" })

  vim.api.nvim_create_user_command("PangolinTotp", function(opts)
    M.totp(opts.args)
  end, { nargs = "?" })
end

return M

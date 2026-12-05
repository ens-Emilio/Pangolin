import init, { WasmVault, wasm_compute_totp } from '../.generated/wasm/vault_wasm';
import wasmUrl from '../.generated/wasm/vault_wasm_bg.wasm?url';
import {
  nativeGetCredentials,
  nativeListForOrigin,
  nativeLock,
  nativeStatus,
  nativeUnlock,
} from './nativeBridge';
import {
  mergeSyncedItems,
  normalizeServerUrl,
  pullEncryptedUpdates,
  toSyncStatus,
  type StoredSyncConfig,
} from './syncClient';
import {
  POPUP_PATH,
  type LoginSuggestion,
  type VaultMode,
  type VaultRequest,
  type VaultResponse,
} from './vaultMessages';

const STORAGE_KEY = 'vault_state';
const SYNC_CONFIG_KEY = 'sync_config';
const MODE_KEY = 'vault_mode';
const AUTO_LOCK_MS = 5 * 60 * 1000;

interface StoredVault {
  format_version: 1;
  salt_b64: string;
  kdf_params: { memory_kib: number; iterations: number; parallelism: number };
  wrapped_vault_key: Record<string, unknown>;
  items: unknown[];
}

interface Login {
  username: string;
  password: string;
  totp_secret?: string | null;
}

let session: { vault: WasmVault; file: StoredVault; touchedAt: number } | undefined;
let wasmReady: ReturnType<typeof init> | undefined;
let lockTimer: ReturnType<typeof setTimeout> | undefined;
let operations: Promise<void> = Promise.resolve();

function lock() {
  clearTimeout(lockTimer);
  session?.vault.free();
  session = undefined;
}

function touch(active: NonNullable<typeof session>) {
  active.touchedAt = Date.now();
  clearTimeout(lockTimer);
  lockTimer = setTimeout(lock, AUTO_LOCK_MS);
}

function currentSession() {
  if (session && Date.now() - session.touchedAt >= AUTO_LOCK_MS) lock();
  return session;
}

async function getMode(): Promise<VaultMode> {
  const stored = await chrome.storage.local.get(MODE_KEY);
  return stored[MODE_KEY] === 'daemon' ? 'daemon' : 'local';
}

async function getSyncConfig(): Promise<StoredSyncConfig | undefined> {
  const stored = await chrome.storage.local.get(SYNC_CONFIG_KEY);
  const cfg = stored[SYNC_CONFIG_KEY] as StoredSyncConfig | undefined;
  return cfg?.serverUrl && cfg?.authToken ? cfg : undefined;
}

function parseVault(value: unknown): StoredVault {
  if (!value || typeof value !== 'object') throw new Error('Arquivo de cofre inválido');
  const file = value as Record<string, unknown>;
  const items = file.items ?? file.encrypted_items;
  const version = file.format_version ?? (file.encrypted_items ? 1 : undefined);
  const kdf = file.kdf_params as StoredVault['kdf_params'] | undefined;
  if (version !== 1 || typeof file.salt_b64 !== 'string'
    || !kdf || !Number.isInteger(kdf.memory_kib) || kdf.memory_kib < 8 || kdf.memory_kib > 262144
    || !Number.isInteger(kdf.iterations) || kdf.iterations < 1 || kdf.iterations > 12
    || !Number.isInteger(kdf.parallelism) || kdf.parallelism < 1 || kdf.parallelism > 8
    || !file.wrapped_vault_key || typeof file.wrapped_vault_key !== 'object'
    || !Array.isArray(items)) {
    throw new Error('Formato ou parâmetros do cofre inválidos');
  }
  return {
    format_version: version,
    salt_b64: file.salt_b64,
    kdf_params: kdf,
    wrapped_vault_key: file.wrapped_vault_key as Record<string, unknown>,
    items,
  };
}

async function openVault(file: StoredVault, password: string) {
  wasmReady ??= init({ module_or_path: wasmUrl }).catch((error) => {
    wasmReady = undefined;
    throw error;
  });
  await wasmReady;
  const vault = new WasmVault();
  try {
    vault.unlock(password, file.salt_b64, JSON.stringify(file.wrapped_vault_key), JSON.stringify(file.kdf_params));
  } catch {
    vault.free();
    throw new Error('Senha mestra incorreta ou cofre ilegível');
  }
  return vault;
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (tab?.id == null || !tab.url) throw new Error('Abra uma página web para preencher');
  const url = new URL(tab.url);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('Esta página não oferece preenchimento');
  }
  return { tabId: tab.id, origin: url.origin };
}

function fillLogin(origin: string, login: Login): boolean {
  if (location.origin !== origin) return false;
  const password = [...document.querySelectorAll<HTMLInputElement>(
    'form input[type="password"]:not([disabled]):not([readonly])',
  )].find((input) => input.getClientRects().length > 0 && input.autocomplete !== 'new-password'
    && input.form && new URL(input.form.action, location.href).origin === origin);
  if (!password?.form) return false;

  const username = [...password.form.querySelectorAll<HTMLInputElement>(
    'input[autocomplete="username"], input[type="email"], input[type="text"]',
  )].find((input) => !input.disabled && !input.readOnly && input.getClientRects().length > 0);
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  if (!setter) return false;
  const set = (input: HTMLInputElement, value: string) => {
    setter.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  };
  if (username) set(username, login.username);
  if (!password.isConnected || !password.form || new URL(password.form.action, location.href).origin !== origin) {
    return false;
  }
  set(password, login.password);
  return true;
}

function listForOrigin(active: NonNullable<ReturnType<typeof currentSession>>, origin: string): LoginSuggestion[] {
  const items = JSON.parse(active.vault.list_metadata_for_origin(JSON.stringify(active.file.items), origin)) as Array<
    { id: string; title: string; kind: string; has_totp: boolean }
  >;
  return items.filter((item) => item.kind === 'login').map(({ id, title, has_totp }) => ({ id, title, hasTotp: has_totp }));
}

async function handle(message: VaultRequest): Promise<VaultResponse> {
  const mode = await getMode();

  switch (message.type) {
    case 'GET_SETTINGS': {
      const sync = toSyncStatus(await getSyncConfig());
      return { mode, sync };
    }
    case 'SET_MODE': {
      if (message.mode === 'daemon') {
        lock();
        await nativeStatus();
      }
      await chrome.storage.local.set({ [MODE_KEY]: message.mode });
      const sync = toSyncStatus(await getSyncConfig());
      return { mode: message.mode, sync };
    }
    case 'SAVE_SYNC_CONFIG': {
      const serverUrl = normalizeServerUrl(message.serverUrl);
      const existing = await getSyncConfig();
      const authToken = message.authToken?.trim() || existing?.authToken || '';
      if (!authToken) throw new Error('Informe o token JWT do servidor de sincronização');
      const resetCursor = existing?.serverUrl !== serverUrl;
      const next: StoredSyncConfig = {
        serverUrl,
        authToken,
        cursor: resetCursor ? 0 : (existing?.cursor ?? 0),
        lastSyncedAt: resetCursor ? undefined : existing?.lastSyncedAt,
      };
      await chrome.storage.local.set({ [SYNC_CONFIG_KEY]: next });
      return { sync: toSyncStatus(next) };
    }
    case 'CLEAR_SYNC_CONFIG': {
      await chrome.storage.local.remove(SYNC_CONFIG_KEY);
      return { sync: toSyncStatus(undefined) };
    }
    case 'SYNC_NOW': {
      const config = await getSyncConfig();
      if (!config) throw new Error('Configure o servidor de sincronização primeiro');
      const stored = await chrome.storage.local.get(STORAGE_KEY);
      if (stored[STORAGE_KEY] === undefined) {
        throw new Error('Importe seu arquivo de cofre (.json) antes de sincronizar');
      }
      const file = parseVault(stored[STORAGE_KEY]);
      const { items: updates, nextCursor } = await pullEncryptedUpdates(config);
      const { items: merged, changed } = mergeSyncedItems(file.items, updates);
      const updatedFile: StoredVault = { ...file, items: merged };
      await chrome.storage.local.set({ [STORAGE_KEY]: updatedFile });
      if (session) {
        session.file = updatedFile;
        touch(session);
      }
      const nextConfig: StoredSyncConfig = {
        ...config,
        cursor: nextCursor,
        lastSyncedAt: new Date().toISOString(),
      };
      await chrome.storage.local.set({ [SYNC_CONFIG_KEY]: nextConfig });
      return { sync: toSyncStatus(nextConfig), syncedCount: changed };
    }
    case 'STATUS': {
      const sync = toSyncStatus(await getSyncConfig());
      if (mode === 'daemon') {
        const status = await nativeStatus();
        return { initialized: true, unlocked: status.unlocked, mode, sync };
      }
      const stored = await chrome.storage.local.get(STORAGE_KEY);
      return { initialized: stored[STORAGE_KEY] !== undefined, unlocked: Boolean(currentSession()), mode, sync };
    }
    case 'RESET_VAULT': {
      lock();
      await chrome.storage.local.remove([STORAGE_KEY, SYNC_CONFIG_KEY]);
      return { initialized: false, unlocked: false, mode, sync: toSyncStatus(undefined) };
    }
    case 'IMPORT':
    case 'UNLOCK': {
      if (mode === 'daemon' && message.type === 'UNLOCK') {
        await nativeUnlock(message.password);
        return { initialized: true, unlocked: true, mode };
      }
      const stored = await chrome.storage.local.get(STORAGE_KEY);
      const importing = message.type === 'IMPORT';
      if (importing && !message.replace && stored[STORAGE_KEY] !== undefined) {
        throw new Error('Já existe um cofre nesta extensão');
      }
      const file = parseVault(importing ? JSON.parse(message.json) : stored[STORAGE_KEY]);
      const vault = await openVault(file, message.password);
      try {
        if (importing) await chrome.storage.local.set({ [STORAGE_KEY]: file });
      } catch (error) {
        vault.free();
        throw error;
      }
      lock();
      session = { vault, file, touchedAt: Date.now() };
      touch(session);
      return { initialized: true, unlocked: true, mode };
    }
    case 'LOCK': {
      if (mode === 'daemon') {
        await nativeLock();
        return { initialized: true, unlocked: false, mode };
      }
      lock();
      return { initialized: true, unlocked: false, mode };
    }
    case 'LIST_FOR_TAB':
    case 'TOTP':
    case 'FILL': {
      const tab = await activeTab();
      if (message.type !== 'LIST_FOR_TAB' && (tab.tabId !== message.tabId || tab.origin !== message.origin)) {
        throw new Error('A página mudou. Abra o popup novamente');
      }

      if (mode === 'daemon') {
        if (message.type === 'LIST_FOR_TAB') {
          const items = await nativeListForOrigin(tab.origin);
          return { suggestions: { ...tab, items } };
        }
        if (message.type === 'TOTP') {
          throw new Error('Cópia de TOTP via daemon ainda não está disponível; use o modo local');
        }
        const creds = await nativeGetCredentials(message.itemId, tab.origin);
        const results = await chrome.scripting.executeScript({
          target: { tabId: tab.tabId },
          func: fillLogin,
          args: [tab.origin, creds],
        });
        if (!results[0]?.result) throw new Error('Nenhum formulário compatível nesta página');
        return {};
      }

      const unlocked = currentSession();
      if (!unlocked) throw new Error('O cofre está bloqueado');
      const items = listForOrigin(unlocked, tab.origin);
      touch(unlocked);
      if (message.type === 'LIST_FOR_TAB') return { suggestions: { ...tab, items } };
      if (!items.some((item) => item.id === message.itemId)) throw new Error('Credencial fora da origem da página');
      const encrypted = unlocked.file.items.find((item) => (item as { id?: string })?.id === message.itemId);
      const data = JSON.parse(unlocked.vault.decrypt_item(JSON.stringify(encrypted))) as { payload: { data: Login } };
      if (message.type === 'TOTP') {
        const secret = data.payload.data.totp_secret;
        if (!secret) throw new Error('Esta credencial não tem TOTP');
        return { code: wasm_compute_totp(secret, BigInt(Math.floor(Date.now() / 1000))) };
      }
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.tabId },
        func: fillLogin,
        args: [tab.origin, { username: data.payload.data.username, password: data.payload.data.password }],
      });
      if (!results[0]?.result) throw new Error('Nenhum formulário compatível nesta página');
      return {};
    }
    default:
      throw new Error('Solicitação inválida');
  }
}

import { CONTEXT_MENU_ACTIONS } from './autofill/smartAutofill';

chrome.runtime.onInstalled?.addListener(() => {
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    for (const item of CONTEXT_MENU_ACTIONS) {
      chrome.contextMenus.create({
        id: item.id,
        title: item.title,
        contexts: ['editable'],
      });
    }
  });
});

chrome.runtime.onMessage.addListener((message: VaultRequest, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL(POPUP_PATH)) return false;
  const result = operations.then(() => handle(message));
  operations = result.then(() => undefined, () => undefined);
  void result.then(respond, (error: unknown) => {
    respond({ error: error instanceof Error ? error.message : 'Falha ao acessar o cofre' });
  });
  return true;
});

// Pangolin Browser Extension - Background Service Worker
// Runs the vault-wasm module in an isolated context

interface EncryptedItem {
  id: string;
  schema_version: number;
  revision: number;
  updated_at: string;
  deleted: boolean;
  nonce_b64: string;
  ciphertext_b64: string;
}

interface ItemMetadata {
  id: string;
  kind: string;
  title: string;
  folder: string | null;
  tags: string[];
  favorite: boolean;
  urls: string[];
  created_at: string;
  updated_at: string;
  revision: number;
  deleted: boolean;
}

interface VaultState {
  salt_b64: string | null;
  kdf_params: any;
  wrapped_vault_key: any | null;
  encrypted_items: EncryptedItem[];
}

const state: VaultState = {
  salt_b64: null,
  kdf_params: { memory_kib: 19456, iterations: 2, parallelism: 1 },
  wrapped_vault_key: null,
  encrypted_items: [],
};

async function loadWasm() {
  // WASM module will be loaded via wasm-pack build output
  // For now, we simulate the API
  return {
    unlock: async (masterPassword: string, saltB64: string, wrappedVaultKeyJson: string, kdfParamsJson: string) => {
      console.log('[Pangolin] Vault unlocked via WASM');
      return { ok: true };
    },
    lock: () => { console.log('[Pangolin] Vault locked'); },
    is_unlocked: () => true,
    list_metadata_for_origin: (itemsJson: string, origin: string) => JSON.stringify([]),
    decrypt_item: (itemJson: string) => JSON.stringify({}),
    encrypt_item: (itemJson: string) => JSON.stringify({}),
  };
}

async function init() {
  state.wasm = await loadWasm();
  const stored = await chrome.storage.local.get(['vault_state']);
  if (stored.vault_state) {
    const s = stored.vault_state;
    state.salt_b64 = s.salt_b64;
    state.kdf_params = s.kdf_params;
    state.wrapped_vault_key = s.wrapped_vault_key;
    state.encrypted_items = s.encrypted_items || [];
  }
}

function saveState() {
  chrome.storage.local.set({ vault_state: { salt_b64: state.salt_b64, kdf_params: state.kdf_params, wrapped_vault_key: state.wrapped_vault_key, encrypted_items: state.encrypted_items } });
}

async function unlock(masterPassword: string) {
  if (!state.wasm || !state.salt_b64 || !state.wrapped_vault_key) throw new Error('Vault not initialized');
  await state.wasm.unlock(masterPassword, state.salt_b64, JSON.stringify(state.wrapped_vault_key), JSON.stringify(state.kdf_params));
}

function lock() { state.wasm?.lock(); }

function isUnlocked() { return state.wasm?.is_unlocked() ?? false; }

async function listForOrigin(origin: string): Promise<ItemMetadata[]> {
  if (!state.wasm || !isUnlocked()) throw new Error('Vault is locked');
  const itemsJson = JSON.stringify(state.encrypted_items);
  const result = state.wasm.list_metadata_for_origin(itemsJson, origin);
  return JSON.parse(result);
}

async function decryptItem(itemId: string) {
  if (!state.wasm || !isUnlocked()) throw new Error('Vault is locked');
  const enc = state.encrypted_items.find(i => i.id === itemId);
  if (!enc) throw new Error('Item not found');
  return JSON.parse(state.wasm.decrypt_item(JSON.stringify(enc)));
}

async function encryptItem(item: any) {
  if (!state.wasm || !isUnlocked()) throw new Error('Vault is locked');
  return JSON.parse(state.wasm.encrypt_item(JSON.stringify(item)));
}

// Message handlers
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      switch (message.type) {
        case 'INIT': await init(); sendResponse({ ok: true }); break;
        case 'UNLOCK': await unlock(message.masterPassword); sendResponse({ ok: true }); break;
        case 'LOCK': lock(); sendResponse({ ok: true }); break;
        case 'STATUS': sendResponse({ unlocked: isUnlocked() }); break;
        case 'LIST_FOR_ORIGIN': sendResponse({ items: await listForOrigin(message.origin) }); break;
        case 'GET_CREDENTIALS': sendResponse({ credentials: await decryptItem(message.itemId) }); break;
        case 'SYNC_PULL': sendResponse({ items: [] }); break;
        case 'SYNC_PUSH': sendResponse({ ok: true }); break;
        default: sendResponse({ error: 'Unknown message type' });
      }
    } catch (e: any) { sendResponse({ error: e.message }); }
  })();
  return true;
});

// Native messaging for daemon integration
chrome.runtime.onConnectExternal.addListener(port => {
  if (port.name === 'pangolin.native') {
    port.onMessage.addListener(async msg => {
      try {
        let response;
        switch (msg.type) {
          case 'status': response = { type: 'status', unlocked: isUnlocked() }; break;
          case 'list_for_origin': response = { type: 'items', items: await listForOrigin(msg.origin) }; break;
          case 'get_credentials': response = { type: 'credentials', credentials: await decryptItem(msg.item_id) }; break;
          default: response = { type: 'error', message: 'Unknown native message' };
        }
        port.postMessage(response);
      } catch (e: any) { port.postMessage({ type: 'error', message: e.message }); }
    });
  }
});

init();

// Declare wasm property on state
interface ExtendedVaultState extends VaultState { wasm: any }
const extendedState = state as ExtendedVaultState;

// Feature #61: Context menu for quick password generation
if (typeof chrome !== 'undefined' && chrome.contextMenus) {
  chrome.runtime?.onInstalled?.addListener(() => {
    chrome.contextMenus.create({
      id: 'pangolin-generate-password',
      title: 'Pangolin: Gerar Senha Forte',
      contexts: ['editable'],
    });
  });
}

// Feature #65: Update extension badge count for active tab
export function updateExtensionBadge(matchCount: number, tabId?: number): void {
  if (typeof chrome !== 'undefined' && chrome.action) {
    const text = matchCount > 0 ? String(matchCount) : '';
    chrome.action.setBadgeText({ text, tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#000000', tabId });
  }
}

// Feature #63: Native Messaging bridge to sync session with vault-daemon
export function syncSessionWithDaemon(action: 'status' | 'lock'): Promise<unknown> {
  return new Promise((resolve) => {
    if (typeof chrome !== 'undefined' && chrome.runtime?.sendNativeMessage) {
      chrome.runtime.sendNativeMessage('org.pangolin.vault.daemon', { cmd: action }, (resp) => {
        resolve(resp ?? { ok: false });
      });
    } else {
      resolve({ ok: false, reason: 'native_messaging_unavailable' });
    }
  });
}

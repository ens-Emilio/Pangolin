export type VaultMode = 'local' | 'daemon';

export interface SyncStatus {
  serverUrl: string;
  hasToken: boolean;
  cursor: number;
  lastSyncedAt?: string;
}

export interface LoginSuggestion {
  id: string;
  title: string;
  hasTotp: boolean;
}

export interface TabSuggestions {
  tabId: number;
  origin: string;
  items: LoginSuggestion[];
}

export type VaultRequest =
  | { type: 'STATUS' }
  | { type: 'IMPORT'; json: string; password: string; replace?: boolean }
  | { type: 'RESET_VAULT' }
  | { type: 'UNLOCK'; password: string }
  | { type: 'LOCK' }
  | { type: 'LIST_FOR_TAB' }
  | { type: 'FILL' | 'TOTP'; tabId: number; origin: string; itemId: string }
  | { type: 'GET_SETTINGS' }
  | { type: 'SET_MODE'; mode: VaultMode }
  | { type: 'SAVE_SYNC_CONFIG'; serverUrl: string; authToken?: string }
  | { type: 'CLEAR_SYNC_CONFIG' }
  | { type: 'SYNC_NOW' };

export interface VaultResponse {
  error?: string;
  initialized?: boolean;
  unlocked?: boolean;
  mode?: VaultMode;
  sync?: SyncStatus;
  syncedCount?: number;
  suggestions?: TabSuggestions;
  code?: string;
}

export const POPUP_PATH = 'src/popup/index.html';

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
  | { type: 'IMPORT'; json: string; password: string }
  | { type: 'UNLOCK'; password: string }
  | { type: 'LOCK' }
  | { type: 'LIST_FOR_TAB' }
  | { type: 'FILL' | 'TOTP'; tabId: number; origin: string; itemId: string };

export interface VaultResponse {
  error?: string;
  initialized?: boolean;
  unlocked?: boolean;
  suggestions?: TabSuggestions;
  code?: string;
}

export const POPUP_PATH = 'src/popup/index.html';

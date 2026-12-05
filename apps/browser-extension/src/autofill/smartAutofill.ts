/**
 * Pillar 5 (#141–#150) & #194: Smart Autofill, Auto-Save/Update, Shadow DOM,
 * HTTP Form Guard, TOTP/Card/Identity Detection, Context Menu & IDN Phishing Guard.
 */

import { extractHostname, matchOriginWithRule, type MatchRule, type VaultItem } from '../utils/pangolin';

export type ExtendedMatchRule = MatchRule | 'never';

export interface SavePromptDecision {
  action: 'none' | 'save_new' | 'update_password';
  existingItemId?: string;
  domain: string;
  username: string;
  password: string;
}

// #141 & #142 Detect new login or password change on form submit
export function evaluateCredentialSubmission(
  pageUrl: string,
  username: string,
  password: string,
  existingItems: VaultItem[],
): SavePromptDecision {
  const domain = extractHostname(pageUrl);
  if (!domain || !password.trim()) {
    return { action: 'none', domain, username, password };
  }
  const match = existingItems.find(
    (item) =>
      extractHostname(item.domain.includes('://') ? item.domain : `https://${item.domain}`) === domain &&
      item.username.toLowerCase() === username.toLowerCase(),
  );
  if (!match) {
    return { action: 'save_new', domain, username, password };
  }
  if (match.password !== password) {
    return {
      action: 'update_password',
      existingItemId: match.id,
      domain,
      username,
      password,
    };
  }
  return { action: 'none', domain, username, password };
}

// #143 TOTP input matcher
export function isTotpInput(input: { autocomplete?: string; name?: string; id?: string }): boolean {
  const ac = (input.autocomplete ?? '').toLowerCase();
  const key = `${input.name ?? ''} ${input.id ?? ''}`.toLowerCase();
  return ac.includes('one-time-code') || /(totp|2fa|mfa|(^|[^a-z])otp([^a-z]|$))/.test(key);
}

// #144 Payment card input classifier
export type CardFieldKind = 'number' | 'name' | 'exp' | 'cvv' | null;

export function classifyCardInput(input: { autocomplete?: string; name?: string }): CardFieldKind {
  const ac = (input.autocomplete ?? '').toLowerCase();
  const name = (input.name ?? '').toLowerCase();
  if (ac === 'cc-number' || /card.?num|ccnum/.test(name)) return 'number';
  if (ac === 'cc-name' || /card.?holder|ccname/.test(name)) return 'name';
  if (ac.startsWith('cc-exp') || /exp(iry|iration)?/.test(name)) return 'exp';
  if (ac === 'cc-csc' || /\b(cvv|cvc|csc)\b/.test(name)) return 'cvv';
  return null;
}

// #145 Identity / address input classifier
export type IdentityFieldKind = 'name' | 'email' | 'tel' | 'address' | 'postal' | null;

export function classifyIdentityInput(input: { autocomplete?: string; type?: string }): IdentityFieldKind {
  const ac = (input.autocomplete ?? '').toLowerCase();
  if (ac === 'name' || ac === 'given-name' || ac === 'family-name') return 'name';
  if (ac === 'email' || input.type === 'email') return 'email';
  if (ac === 'tel' || input.type === 'tel') return 'tel';
  if (ac === 'street-address' || ac === 'address-line1') return 'address';
  if (ac === 'postal-code') return 'postal';
  return null;
}

// #146 Recursive Shadow DOM input query
export function queryAllInputsDeep(root: Document | ShadowRoot): HTMLInputElement[] {
  const inputs: HTMLInputElement[] = Array.from(root.querySelectorAll('input'));
  const all = root.querySelectorAll('*');
  for (const el of Array.from(all)) {
    if (el.shadowRoot) {
      inputs.push(...queryAllInputsDeep(el.shadowRoot));
    }
  }
  return inputs;
}

// #147 Insecure HTTP form guard (allows localhost / 127.0.0.1 for local dev)
export function isInsecureHttpForm(pageUrl: string): boolean {
  try {
    const parsed = new URL(pageUrl);
    if (parsed.protocol !== 'http:') return false;
    return parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1';
  } catch {
    return true;
  }
}

// #148 Extended per-item match rule including 'never'
export function matchOriginExtended(
  tabUrl: string,
  pattern: string,
  rule: ExtendedMatchRule,
): boolean {
  if (rule === 'never') return false;
  return matchOriginWithRule(tabUrl, pattern, rule);
}

// #149 Global autofill shortcut matcher (Ctrl+Shift+L / Cmd+Shift+L)
export function isAutofillShortcut(e: {
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  key: string;
}): boolean {
  return (e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'l';
}

// #150 Context menu action definitions
export const CONTEXT_MENU_ACTIONS = [
  { id: 'pangolin-fill-login', title: 'Pangolin: Preencher login' },
  { id: 'pangolin-fill-totp', title: 'Pangolin: Preencher código TOTP' },
  { id: 'pangolin-generate-pw', title: 'Pangolin: Gerar e preencher senha forte' },
] as const;

// #194 IDN / Punycode homograph phishing detector
export function detectIdnHomographRisk(pageUrl: string): { suspicious: boolean; reason: string } {
  const host = extractHostname(pageUrl);
  if (!host) return { suspicious: false, reason: '' };
  if (host.split('.').some((label) => label.toLowerCase().startsWith('xn--'))) {
    return {
      suspicious: true,
      reason: `Domínio internacionalizado (Punycode: ${host}) detectado — verifique possível ataque homógrafo.`,
    };
  }
  return { suspicious: false, reason: '' };
}

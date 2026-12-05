import { describe, expect, it } from 'vitest';
import {
  classifyCardInput,
  classifyIdentityInput,
  CONTEXT_MENU_ACTIONS,
  detectIdnHomographRisk,
  evaluateCredentialSubmission,
  isAutofillShortcut,
  isInsecureHttpForm,
  isTotpInput,
  matchOriginExtended,
} from './smartAutofill';
import type { VaultItem } from '../utils/pangolin';

describe('smartAutofill (Pillar 5 #141–#150 & #194)', () => {
  const existing: VaultItem[] = [
    {
      id: '1',
      title: 'GitHub',
      username: 'alice',
      domain: 'github.com',
      password: 'old-password',
      tags: [],
      updatedAt: '2026-01-01T00:00:00Z',
    },
  ];

  it('detects new credential save and password update prompts', () => {
    expect(
      evaluateCredentialSubmission('https://gitlab.com/login', 'bob', 'pw1', existing).action,
    ).toBe('save_new');
    expect(
      evaluateCredentialSubmission('https://github.com/login', 'alice', 'new-password', existing),
    ).toMatchObject({ action: 'update_password', existingItemId: '1' });
    expect(
      evaluateCredentialSubmission('https://github.com/login', 'alice', 'old-password', existing).action,
    ).toBe('none');
  });

  it('classifies TOTP, card, and identity fields accurately', () => {
    expect(isTotpInput({ autocomplete: 'one-time-code' })).toBe(true);
    expect(isTotpInput({ name: 'totp_code' })).toBe(true);
    expect(classifyCardInput({ autocomplete: 'cc-number' })).toBe('number');
    expect(classifyCardInput({ autocomplete: 'cc-csc' })).toBe('cvv');
    expect(classifyIdentityInput({ autocomplete: 'postal-code' })).toBe('postal');
  });

  it('blocks insecure HTTP forms except localhost and supports never rule + shortcut + IDN check', () => {
    expect(isInsecureHttpForm('http://bank.example/login')).toBe(true);
    expect(isInsecureHttpForm('http://localhost:3000/login')).toBe(false);
    expect(isInsecureHttpForm('https://bank.example/login')).toBe(false);

    expect(matchOriginExtended('https://github.com', 'github.com', 'never')).toBe(false);
    expect(isAutofillShortcut({ ctrlKey: true, metaKey: false, shiftKey: true, key: 'L' })).toBe(true);
    expect(CONTEXT_MENU_ACTIONS.length).toBe(3);

    expect(detectIdnHomographRisk('https://xn--pypal-4ve.com').suspicious).toBe(true);
    expect(detectIdnHomographRisk('https://paypal.com').suspicious).toBe(false);
  });
});

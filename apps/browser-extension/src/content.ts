// Pangolin Browser Extension - Content Script
// Detects login forms and communicates with background for autofill

interface LoginForm {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  form: HTMLFormElement | null;
  origin: string;
}

function findLoginForms(): LoginForm[] {
  const forms: LoginForm[] = [];
  const passwordFields = document.querySelectorAll<HTMLInputElement>('input[type="password"]');

  passwordFields.forEach(pwd => {
    const form = pwd.closest('form');
    if (!form) return;

    const usernameSelectors = [
      'input[type="text"]',
      'input[type="email"]',
      'input[name*="user"]',
      'input[name*="email"]',
      'input[name*="login"]',
      'input[id*="user"]',
      'input[id*="email"]',
      'input[id*="login"]',
    ];

    let usernameField: HTMLInputElement | null = null;
    for (const selector of usernameSelectors) {
      const candidate = form.querySelector<HTMLInputElement>(selector);
      if (candidate && candidate !== pwd) { usernameField = candidate; break; }
    }

    if (usernameField || form.querySelector('input[type="submit"]')) {
      forms.push({ username: usernameField, password: pwd, form: form as HTMLFormElement, origin: window.location.origin });
    }
  });
  return forms;
}

function fillForm(form: LoginForm, credentials: { username: string; password: string }) {
  if (form.username) {
    form.username.value = credentials.username;
    form.username.dispatchEvent(new Event('input', { bubbles: true }));
    form.username.dispatchEvent(new Event('change', { bubbles: true }));
  }
  if (form.password) {
    form.password.value = credentials.password;
    form.password.dispatchEvent(new Event('input', { bubbles: true }));
    form.password.dispatchEvent(new Event('change', { bubbles: true }));
  }
}

function showAutocomplete(form: LoginForm, items: any[]) {
  if (!form.username) return;
  const existing = document.getElementById('pangolin-autocomplete');
  if (existing) existing.remove();

  const container = document.createElement('div');
  container.id = 'pangolin-autocomplete';
  container.style.cssText = `position: absolute; z-index: 2147483647; background: rgba(23, 26, 35, 0.78); backdrop-filter: blur(22px) saturate(160%); -webkit-backdrop-filter: blur(22px) saturate(160%); border: 1px solid rgba(255, 255, 255, 0.14); border-radius: 8px; padding: 8px; min-width: 280px; max-width: 400px; font-family: system-ui, -apple-system, sans-serif; font-size: 13px; color: #e6e8ef; box-shadow: 0 12px 32px rgba(0,0,0,0.55), inset 0 1px 0 rgba(255,255,255,0.16);`;

  const rect = form.username.getBoundingClientRect();
  container.style.top = `${rect.bottom + window.scrollY + 4}px`;
  container.style.left = `${rect.left + window.scrollX}px`;

  items.forEach(item => {
    const login = item.payload?.data || {};
    const btn = document.createElement('button');
    btn.style.cssText = 'width: 100%; text-align: left; padding: 8px 12px; border: none; background: transparent; color: inherit; border-radius: 4px; cursor: pointer; font-size: 13px;';
    btn.innerHTML = `<strong>${item.title}</strong><br><small style="color:#9aa3b2">${login.username || ''}</small>`;
    btn.onmouseenter = () => btn.style.background = 'rgba(255,255,255,0.08)';
    btn.onmouseleave = () => btn.style.background = 'transparent';
    btn.onclick = () => { fillForm(form, { username: login.username || '', password: login.password || '' }); container.remove(); };
    container.appendChild(btn);
  });

  document.body.appendChild(container);
  const closeHandler = (e: MouseEvent) => { if (!container.contains(e.target as Node)) { container.remove(); document.removeEventListener('click', closeHandler); } };
  setTimeout(() => document.addEventListener('click', closeHandler), 0);
}

function attachFormListeners() {
  const forms = findLoginForms();
  forms.forEach(form => {
    const trigger = form.username || form.password;
    if (!trigger) return;
    trigger.addEventListener('focus', async () => {
      if (!form.username && !form.password) return;
      try {
        const response = await chrome.runtime.sendMessage({ type: 'LIST_FOR_ORIGIN', origin: form.origin });
        if (response?.items?.length) showAutocomplete(form, response.items);
      } catch (e) { console.debug('Pangolin: vault locked or error', e); }
    });
  });
}

const observer = new MutationObserver(() => attachFormListeners());
observer.observe(document.body, { childList: true, subtree: true });

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', attachFormListeners);
} else {
  attachFormListeners();
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'FILL_CREDENTIALS') {
    const forms = findLoginForms();
    const form = forms[0];
    if (form) { fillForm(form, message.credentials); sendResponse({ ok: true }); }
    else sendResponse({ error: 'No login form found' });
  }
  return true;
});

// Feature #62: Block autofill inside suspicious cross-origin iframes
export function isCrossOriginIframe(): boolean {
  try {
    return window.self !== window.top && window.top?.location.origin !== window.location.origin;
  } catch {
    return true;
  }
}

// Feature #58: Autofill 6-digit TOTP input
export function autofillTotpField(code: string): boolean {
  if (isCrossOriginIframe()) return false;
  const input = document.querySelector<HTMLInputElement>(
    'input[autocomplete="one-time-code"], input[name*="totp" i], input[name*="otp" i], input[maxlength="6"]'
  );
  if (!input) return false;
  input.value = code.replace(/\s+/g, '');
  input.dispatchEvent(new Event('input', { bubbles: true }));
  return true;
}

// Feature #56 & #57: Detect new login or password change on form submit
document.addEventListener(
  'submit',
  (ev) => {
    if (isCrossOriginIframe()) return;
    const form = ev.target as HTMLFormElement | null;
    if (!form) return;
    const pwField = form.querySelector<HTMLInputElement>('input[type="password"]');
    if (!pwField || !pwField.value) return;
    const userField = form.querySelector<HTMLInputElement>(
      'input[type="email"], input[type="text"], input[name*="user" i], input[name*="login" i]'
    );
    if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage({
        type: 'DETECTED_LOGIN_SUBMIT',
        payload: {
          origin: window.location.origin,
          username: userField?.value ?? '',
          hasPassword: true,
        },
      });
    }
  },
  true
);

import {
  detectIdnHomographRisk,
  isAutofillShortcut,
  isInsecureHttpForm,
  isTotpInput,
  queryAllInputsDeep,
} from './autofill/smartAutofill';

// Feature #59: Autofill Credit/Debit Card fields on checkout forms
export function autofillCardFields(card: {
  name: string;
  number: string;
  exp: string;
  cvv: string;
}): boolean {
  if (isCrossOriginIframe() || isInsecureHttpForm(window.location.href)) return false;
  let filled = false;
  const setVal = (selector: string, value: string) => {
    const el = document.querySelector<HTMLInputElement>(selector);
    if (el && value) {
      el.value = value;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      filled = true;
    }
  };
  setVal('input[autocomplete="cc-name"]', card.name);
  setVal('input[autocomplete="cc-number"]', card.number);
  setVal('input[autocomplete="cc-exp"]', card.exp);
  setVal('input[autocomplete="cc-csc"]', card.cvv);
  return filled;
}

// Pillar 5 (#143, #146, #147, #149, #194): TOTP Shadow DOM autofill, IDN/HTTP guard & Ctrl+Shift+L shortcut
export function autofillTotpField(code: string): boolean {
  if (isCrossOriginIframe() || isInsecureHttpForm(window.location.href)) return false;
  const inputs = queryAllInputsDeep(document);
  const totpEl = inputs.find((el) =>
    isTotpInput({ autocomplete: el.autocomplete, name: el.name, id: el.id }),
  );
  if (!totpEl) return false;
  totpEl.value = code.replace(/\s+/g, '');
  totpEl.dispatchEvent(new Event('input', { bubbles: true }));
  return true;
}

window.addEventListener('keydown', (e) => {
  if (!isAutofillShortcut(e)) return;
  if (isInsecureHttpForm(window.location.href)) return;
  const idn = detectIdnHomographRisk(window.location.href);
  if (idn.suspicious) {
    console.warn('[Pangolin]', idn.reason);
    return;
  }
  e.preventDefault();
  chrome.runtime?.sendMessage?.({ type: 'SHORTCUT_AUTOFILL_REQUEST', origin: window.location.origin });
});

// Pillar 5 (#141, #142): In-page credential capture on form submit
document.addEventListener(
  'submit',
  (ev) => {
    if (isCrossOriginIframe() || isInsecureHttpForm(window.location.href)) return;
    const form = ev.target;
    if (!(form instanceof HTMLFormElement)) return;
    const pwEl = form.querySelector<HTMLInputElement>('input[type="password"]');
    if (!pwEl?.value) return;
    const userEl = form.querySelector<HTMLInputElement>(
      'input[type="email"], input[type="text"], input[autocomplete="username"]',
    );
    chrome.runtime?.sendMessage?.({
      type: 'CREDENTIAL_SUBMITTED',
      origin: window.location.origin,
      username: userEl?.value ?? '',
      password: pwEl.value,
    });
  },
  true,
);

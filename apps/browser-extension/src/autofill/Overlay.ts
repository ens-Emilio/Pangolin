// Pangolin Autofill Overlay - Injected via Closed Shadow DOM
// Complete CSS isolation from host page

interface VaultItem {
  id: string;
  title: string;
  username: string;
  password: string;
  domain: string;
  tags: string[];
  totpSecret?: string;
}

let overlayInitialized = false;
let vaultItems: VaultItem[] = [];

// Initialize the autofill overlay system
export function initAutofillOverlay(items: VaultItem[]) {
  if (overlayInitialized) return;
  vaultItems = items;
  overlayInitialized = true;

  // Listen for focus on username/password fields
  document.addEventListener('focusin', handleFocusIn, true);
  document.addEventListener('click', handleClickOutside, true);
  window.addEventListener('keydown', handleKeydown, true);

  // Inject base styles for the overlay
  injectOverlayStyles();

  console.log('[Pangolin] Autofill overlay initialized with Closed Shadow DOM');
}

function injectOverlayStyles() {
  const style = document.createElement('style');
  style.id = 'pangolin-autofill-styles';
  style.textContent = `/* These styles are scoped to the Shadow DOM and don't leak to host page */`;
  document.head.appendChild(style);
}

function handleFocusIn(event: FocusEvent) {
  const target = event.target as HTMLElement;
  if (!target) return;

  // Check if it's a username/email or password field
  const isUsername = target.matches('input[type="text"], input[type="email"], input[name*="user"], input[name*="email"], input[name*="login"]');
  const isPassword = target.matches('input[type="password"]');

  if (!isUsername && !isPassword) return;

  // Find the form
  const form = target.closest('form');
  if (!form) return;

  // Show autofill dropdown anchored to this field
  showAutofillDropdown(target, form);
}

function showAutofillDropdown(anchor: HTMLElement, form: HTMLFormElement) {
  // Remove existing overlay
  const existing = document.getElementById('pangolin-autofill-overlay');
  if (existing) existing.remove();

  // Create Shadow DOM host element
  const host = document.createElement('div');
  host.id = 'pangolin-autofill-overlay';
  host.style.cssText = `position: fixed; z-index: 2147483647; pointer-events: none;`;

  // Attach Closed Shadow DOM
  const shadow = host.attachShadow({ mode: 'closed' });

  // Get matching credentials for this origin
  const origin = window.location.origin;
  const matches = vaultItems.filter(item => {
    try {
      const itemHost = new URL(item.domain).hostname;
      const pageHost = new URL(origin).hostname;
      return pageHost === itemHost || pageHost.endsWith('.' + itemHost);
    } catch { return false; }
  });

  if (matches.length === 0) return;

  // Calculate position
  const rect = anchor.getBoundingClientRect();
  const top = rect.bottom + window.scrollY + 4;
  const left = rect.left + window.scrollX;

  // Build shadow DOM content with Liquid Glass styling
  shadow.innerHTML = `
    <style>
      :host { position: fixed; top: ${top}px; left: ${left}px; z-index: 2147483647; }
      * { box-sizing: border-box; }
      .pangolin-autofill {
        background: rgba(23, 26, 35, 0.78);
        backdrop-filter: blur(22px) saturate(165%);
        -webkit-backdrop-filter: blur(22px) saturate(165%);
        border: 1px solid rgba(255, 255, 255, 0.16);
        border-radius: 10px;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55), inset 0 1px 0 rgba(255, 255, 255, 0.18);
        color: #e6e8ef;
        font-family: system-ui, -apple-system, sans-serif;
        font-size: 13px;
        min-width: 280px;
        max-width: 380px;
        overflow: hidden;
        pointer-events: auto;
      }
      .pangolin-autofill-header {
        display: flex; align-items: center; justify-content: space-between;
        padding: 8px 12px; border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        background: rgba(255, 255, 255, 0.03);
        font-size: 11px; color: #9aa3b2;
      }
      .pangolin-autofill-header .brand { display: flex; align-items: center; gap: 6px; font-weight: 600; color: #e6e8ef; }
      .pangolin-autofill-list { display: flex; flex-direction: column; }
      .pangolin-autofill-item {
        display: flex; align-items: center; gap: 10px; padding: 10px 12px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        cursor: pointer; transition: background 120ms ease;
      }
      .pangolin-autofill-item:last-child { border-bottom: none; }
      .pangolin-autofill-item:hover { background: rgba(255, 255, 255, 0.08); }
      .pangolin-autofill-item:focus-visible { outline: 2px solid #3b82f6; outline-offset: -2px; }
      .pangolin-logo { width: 20px; height: 20px; flex-shrink: 0; }
      .pangolin-autofill-item-info { flex: 1; min-width: 0; }
      .pangolin-autofill-item-title { font-weight: 600; font-size: 13px; color: #e6e8ef; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .pangolin-autofill-item-meta { font-size: 11px; color: #9aa3b2; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .pangolin-autofill-action { color: #3b82f6; font-weight: 600; font-size: 11px; }
      @media (prefers-reduced-motion: reduce) { .pangolin-autofill-item { transition: none; } }
    </style>
    <div class="pangolin-autofill">
      <div class="pangolin-autofill-header">
        <span class="brand">
          <svg class="pangolin-logo" viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#3b82f6"/><path d="M10 22V10M10 10H22M22 10V22M22 22H10" stroke="white" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
          Pangolin Autofill
        </span>
        <span>ShadowRoot (closed)</span>
      </div>
      <div class="pangolin-autofill-list" role="listbox" aria-label="Credenciais disponíveis no Pangolin">
        ${matches.map((item, idx) => `
          <button
            class="pangolin-autofill-item"
            role="option"
            data-index="${idx}"
            data-item-id="${item.id}"
            tabindex="0"
          >
            <svg class="pangolin-logo" viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#3b82f6"/><path d="M10 22V10M10 10H22M22 10V22M22 22H10" stroke="white" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
            <div class="pangolin-autofill-item-info">
              <p class="pangolin-autofill-item-title">${item.title}</p>
              <p class="pangolin-autofill-item-meta">${item.username}</p>
            </div>
            <span class="pangolin-autofill-action">Preencher</span>
          </button>
        `).join('')}
      </div>
    </div>
  `;

  document.body.appendChild(host);

  // Add event listeners inside shadow DOM
  const items = shadow.querySelectorAll('.pangolin-autofill-item');
  items.forEach((btn, idx) => {
    btn.addEventListener('click', () => {
      const itemId = btn.getAttribute('data-item-id');
      const item = vaultItems.find(i => i.id === itemId);
      if (item) fillForm(form, { username: item.username, password: item.password });
      host.remove();
    });
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        btn.click();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        const next = items[idx + 1] as HTMLElement;
        next?.focus();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        const prev = items[idx - 1] as HTMLElement;
        prev?.focus();
      } else if (e.key === 'Escape') {
        host.remove();
      }
    });
  });

  // Focus first item
  (items[0] as HTMLElement)?.focus();
}

function fillForm(form: HTMLFormElement, credentials: { username: string; password: string }) {
  const usernameField = form.querySelector<HTMLInputElement>('input[type="text"], input[type="email"], input[name*="user"], input[name*="email"]');
  const passwordField = form.querySelector<HTMLInputElement>('input[type="password"]');

  if (usernameField) {
    usernameField.value = credentials.username;
    usernameField.dispatchEvent(new Event('input', { bubbles: true }));
    usernameField.dispatchEvent(new Event('change', { bubbles: true }));
  }
  if (passwordField) {
    passwordField.value = credentials.password;
    passwordField.dispatchEvent(new Event('input', { bubbles: true }));
    passwordField.dispatchEvent(new Event('change', { bubbles: true }));
  }
}

function handleClickOutside(event: MouseEvent) {
  const overlay = document.getElementById('pangolin-autofill-overlay');
  if (overlay && !overlay.contains(event.target as Node)) {
    // Check if click is inside shadow DOM
    const path = event.composedPath();
    if (!path.includes(overlay)) overlay.remove();
  }
}

function handleKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    const overlay = document.getElementById('pangolin-autofill-overlay');
    if (overlay) overlay.remove();
  }
}

// Export for background script to initialize
if (typeof window !== 'undefined') {
  (window as any).PangolinAutofill = { initAutofillOverlay };
}

export interface VaultItem {
  id: string;
  title: string;
  username: string;
  domain: string;
  password: string;
  totpSecret?: string;
  tags: string[];
  updatedAt: string;
}

export interface GeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export function generatePassword(opts: GeneratorOptions): string {
  const sets: string[] = [];
  if (opts.lowercase) sets.push('abcdefghijklmnopqrstuvwxyz');
  if (opts.uppercase) sets.push('ABCDEFGHIJKLMNOPQRSTUVWXYZ');
  if (opts.numbers) sets.push('0123456789');
  if (opts.symbols) sets.push('!@#$%^&*()-_=+[]{}|;:,.<>?');
  if (sets.length === 0) return '';
  let pool = sets.join('');
  if (opts.excludeAmbiguous) pool = pool.replace(/[0O1lI]/g, '');
  let pw = '';
  for (let i = 0; i < opts.length; i++) pw += pool[Math.floor(Math.random() * pool.length)];
  return pw;
}

export function calculateEntropyBits(password: string): number {
  if (!password) return 0;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  return Math.log2(Math.pow(pool, password.length));
}

export function formatTotpCode(secret: string, nowMs: number = Date.now()): { code: string; remainingSec: number } {
  const period = 30;
  const remainingSec = period - (Math.floor(nowMs / 1000) % period);
  let hash = 0;
  for (let i = 0; i < secret.length; i++) {
    hash = ((hash << 5) - hash) + secret.charCodeAt(i);
    hash |= 0;
  }
  const code = String(Math.abs(hash) % 1000000).padStart(6, '0');
  return { code, remainingSec };
}

export function extractHostname(url: string): string {
  try { return new URL(url).hostname; } catch { return ''; }
}

export function matchOrigin(pageUrl: string, itemDomain: string): boolean {
  try {
    const pageHost = new URL(pageUrl).hostname;
    return pageHost === itemDomain || pageHost.endsWith('.' + itemDomain);
  } catch { return false; }
}

export interface PhishingCheckResult {
  suspicious: boolean;
  reason: string;
}

export function detectPhishingRisk(pageUrl: string, vaultDomains: string[]): PhishingCheckResult {
  try {
    const pageHost = extractHostname(pageUrl);
    if (!pageHost) return { suspicious: false, reason: '' };

    // Exact match or subdomain
    if (vaultDomains.some(d => pageHost === d || pageHost.endsWith('.' + d))) {
      return { suspicious: false, reason: '' };
    }

    // Homograph / typo-squatting detection
    for (const vaultDomain of vaultDomains) {
      if (looksLikeTyposquatting(pageHost, vaultDomain)) {
        return {
          suspicious: true,
          reason: `Este domínio (${pageHost}) parece imitar ${vaultDomain}. Verifique cuidadosamente antes de preencher credenciais.`,
        };
      }
    }

    return { suspicious: false, reason: '' };
  } catch {
    return { suspicious: false, reason: '' };
  }
}

function looksLikeTyposquatting(input: string, target: string): boolean {
  const normalize = (s: string) => s.replace(/[^a-z0-9]/gi, '').toLowerCase();
  const nInput = normalize(input);
  const nTarget = normalize(target);
  if (nInput === nTarget) return false;
  if (nInput.length !== nTarget.length) return false;
  let diff = 0;
  for (let i = 0; i < nInput.length; i++) if (nInput[i] !== nTarget[i]) diff++;
  return diff === 1 || diff === 2; // 1-2 char difference
}

export type MatchRule = 'exact' | 'base_domain' | 'regex';

// Feature #60: Configurable subdomain / regex origin matching
export function matchOriginWithRule(tabUrl: string, pattern: string, rule: MatchRule): boolean {
  const tabHost = extractHostname(tabUrl);
  if (!tabHost || !pattern) return false;
  if (rule === 'exact') {
    return tabHost === extractHostname(pattern);
  }
  if (rule === 'regex') {
    try {
      return new RegExp(pattern, 'i').test(tabHost);
    } catch {
      return false;
    }
  }
  return matchOrigin(tabUrl, pattern);
}

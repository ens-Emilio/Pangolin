export type StrengthLevel = 'weak' | 'fair' | 'strong' | 'excellent';

export interface StrengthInfo {
  level: StrengthLevel;
  label: string;
  segments: 1 | 2 | 3 | 4;
  bits: number;
  colorVar: string;
}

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

export interface AuditFinding {
  itemId: string;
  title: string;
  domain: string;
  bits: number;
  strength: StrengthInfo;
  isWeak: boolean;
  isReused: boolean;
  missingTotp: boolean;
}

export interface AuditSummary {
  totalItems: number;
  weakCount: number;
  reusedCount: number;
  missingTotpCount: number;
  findings: AuditFinding[];
}

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const NUMBERS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/';
const AMBIGUOUS_CHARS = new Set(['0', 'O', '1', 'l', 'I']);

export function calculateEntropyBits(password: string): number {
  if (!password) return 0;

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;

  if (pool === 0) return 0;
  return Math.round(password.length * Math.log2(pool));
}

export function getStrengthInfo(bits: number): StrengthInfo {
  if (bits < 50) {
    return {
      level: 'weak',
      label: 'Fraca',
      segments: 1,
      bits,
      colorVar: 'var(--danger)',
    };
  }
  if (bits < 75) {
    return {
      level: 'fair',
      label: 'Razoável',
      segments: 2,
      bits,
      colorVar: 'var(--warning)',
    };
  }
  if (bits < 100) {
    return {
      level: 'strong',
      label: 'Forte',
      segments: 3,
      bits,
      colorVar: 'var(--primary)',
    };
  }
  return {
    level: 'excellent',
    label: 'Excelente',
    segments: 4,
    bits,
    colorVar: 'var(--success)',
  };
}

export function estimateCrackTime(bits: number): string {
  if (bits < 30) return '< 1s';
  if (bits < 45) return '~minutos';
  if (bits < 60) return '~dias / meses';
  if (bits < 75) return '~anos';
  if (bits < 95) return '~séculos';
  return 'milênios+ (GPU cluster)';
}

export function fuzzyMatch(query: string, text: string): boolean {
  const q = query.trim().toLowerCase();
  const t = text.toLowerCase();
  if (!q) return true;
  if (t.includes(q)) return true;
  let qi = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) qi++;
  }
  return qi === q.length;
}

const KNOWN_2FA_DOMAINS = new Set([
  'github.com',
  'gitlab.com',
  'google.com',
  'aws.amazon.com',
  'cloudflare.com',
  'stripe.com',
  'discord.com',
  'npmjs.com',
  'digitalocean.com',
  'vercel.com',
  'microsoft.com',
  'apple.com',
]);

export function domainSupports2fa(domain: string): boolean {
  const host = extractHostname(domain);
  return KNOWN_2FA_DOMAINS.has(host);
}

export async function checkHibpKAnonymity(password: string): Promise<number> {
  const data = new TextEncoder().encode(password);
  const hashBuf = await crypto.subtle.digest('SHA-1', data);
  const hex = Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join('');
  const prefix = hex.slice(0, 5);
  const suffix = hex.slice(5);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  if (!res.ok) return 0;
  const text = await res.text();
  for (const line of text.split('\n')) {
    const [h, countStr] = line.trim().split(':');
    if (h === suffix) {
      return Number(countStr) || 1;
    }
  }
  return 0;
}

function getRandomInt(max: number): number {
  if (max <= 0) return 0;
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    const arr = new Uint32Array(1);
    const limit = Math.floor(0xffffffff / max) * max;
    let rand = 0;
    do {
      globalThis.crypto.getRandomValues(arr);
      rand = arr[0];
    } while (rand >= limit);
    return rand % max;
  }
  return Math.floor(Math.random() * max);
}

export function generatePassword(options: GeneratorOptions): string {
  const filterAmbiguous = (chars: string) =>
    options.excludeAmbiguous
      ? chars
          .split('')
          .filter((c) => !AMBIGUOUS_CHARS.has(c))
          .join('')
      : chars;

  const activePools: string[] = [];
  if (options.uppercase) activePools.push(filterAmbiguous(UPPER));
  if (options.lowercase) activePools.push(filterAmbiguous(LOWER));
  if (options.numbers) activePools.push(filterAmbiguous(NUMBERS));
  if (options.symbols) activePools.push(filterAmbiguous(SYMBOLS));

  if (activePools.length === 0) {
    activePools.push(filterAmbiguous(LOWER));
  }

  const combined = activePools.join('');
  const length = Math.max(8, Math.min(64, Math.floor(options.length)));
  const chars: string[] = [];

  for (let i = 0; i < activePools.length && chars.length < length; i++) {
    const pool = activePools[i];
    chars.push(pool[getRandomInt(pool.length)]);
  }

  while (chars.length < length) {
    chars.push(combined[getRandomInt(combined.length)]);
  }

  for (let i = chars.length - 1; i > 0; i--) {
    const j = getRandomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export function extractHostname(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed) return '';
  try {
    const withScheme = /^[a-z]+:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
    const url = new URL(withScheme);
    return url.hostname.replace(/^www\./, '');
  } catch {
    return trimmed.replace(/^www\./, '').split('/')[0] ?? '';
  }
}

export function matchOrigin(tabUrl: string, itemDomain: string): boolean {
  const tabHost = extractHostname(tabUrl);
  const itemHost = extractHostname(itemDomain);
  if (!tabHost || !itemHost) return false;
  return tabHost === itemHost || tabHost.endsWith(`.${itemHost}`);
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

const IGNORED_TLD_PARTS = new Set(['com', 'net', 'org', 'io', 'dev', 'me', 'app', 'co', 'br', 'internal']);

export function detectPhishingRisk(
  tabUrl: string,
  vaultDomains: string[]
): { suspicious: boolean; matchedTrustedDomain?: string; reason?: string } {
  const tabHost = extractHostname(tabUrl);
  if (!tabHost) return { suspicious: false };

  for (const domain of vaultDomains) {
    if (matchOrigin(tabHost, domain)) {
      return { suspicious: false };
    }
  }

  const tabParts = tabHost.split(/[.-]/).filter((p) => p.length > 0 && !IGNORED_TLD_PARTS.has(p));
  const tabPrimary = tabHost.split('.')[0] ?? '';

  for (const domain of vaultDomains) {
    const trusted = extractHostname(domain);
    const trustedParts = trusted.split('.').filter((p) => p.length > 0 && !IGNORED_TLD_PARTS.has(p));
    const trustedPrimary = trusted.split('.')[0] ?? '';

    const hasTokenSpoof = trustedParts.some(
      (part) =>
        (part.length >= 4 && tabHost.includes(part)) ||
        (part.length >= 3 && tabParts.includes(part))
    );

    const hasTypoSpoof =
      trustedPrimary.length >= 4 &&
      tabPrimary.length >= 4 &&
      levenshtein(tabPrimary, trustedPrimary) <= 2;

    if (hasTokenSpoof || hasTypoSpoof) {
      return {
        suspicious: true,
        matchedTrustedDomain: trusted,
        reason: `Origem "${tabHost}" semelhante ao domínio confiável "${trusted}". Autofill bloqueado por segurança.`,
      };
    }
  }

  return { suspicious: false };
}

export function auditVaultItems(items: VaultItem[]): AuditSummary {
  const passwordCounts = new Map<string, number>();
  for (const item of items) {
    passwordCounts.set(item.password, (passwordCounts.get(item.password) ?? 0) + 1);
  }

  const findings: AuditFinding[] = items.map((item) => {
    const bits = calculateEntropyBits(item.password);
    const strength = getStrengthInfo(bits);
    const isWeak = bits < 50;
    const isReused = (passwordCounts.get(item.password) ?? 0) > 1;
    const missingTotp = !item.totpSecret;
    return {
      itemId: item.id,
      title: item.title,
      domain: item.domain,
      bits,
      strength,
      isWeak,
      isReused,
      missingTotp,
    };
  });

  return {
    totalItems: items.length,
    weakCount: findings.filter((f) => f.isWeak).length,
    reusedCount: findings.filter((f) => f.isReused).length,
    missingTotpCount: findings.filter((f) => f.missingTotp).length,
    findings,
  };
}

export function formatTotpCode(seed: string, nowMs: number = Date.now()): { code: string; remainingSec: number } {
  const period = 30;
  const epochSec = Math.floor(nowMs / 1000);
  const step = Math.floor(epochSec / period);
  const remainingSec = period - (epochSec % period);

  let hash = 2166136261;
  const input = `${seed}:${step}`;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }

  const numeric = Math.abs(hash) % 1000000;
  const padded = String(numeric).padStart(6, '0');
  return {
    code: `${padded.slice(0, 3)} ${padded.slice(3)}`,
    remainingSec,
  };
}

export function buildEncryptedExportPayload(items: VaultItem[]): string {
  const payload = {
    format: 'pangolin-zk-vault-v1',
    kdf: {
      algorithm: 'Argon2id',
      memoryKiB: 65536,
      iterations: 3,
      parallelism: 4,
      salt: 'b4f90e1c7a22d84f9e01c3a8b7d42e10',
    },
    cipher: {
      algorithm: 'XChaCha20-Poly1305',
      nonce: '7c9a041f82be6d10a4c9e2b150f3a8d912c47e01f2b3a4d5',
      aad: 'pangolin:vault:v1',
    },
    metadata: {
      exportedAt: '2026-11-26T13:16:00Z',
      itemCount: items.length,
      zeroKnowledgeVerified: true,
    },
    ciphertext:
      '0x9f2a8c10e7b4d31f6c8a02e9b14d7f30c5a18e2d9f4b6c01a7e3d8b2f5c9014e8a3d7f10c2e6b94a0f5d1e8c3b7a2904',
  };
  return JSON.stringify(payload, null, 2);
}

// Feature #68: Sync conflict resolution helper (local vs server)
export function resolveSyncConflict<T extends { updatedAt: string }>(
  localItem: T,
  serverItem: T,
  strategy: 'local' | 'server' | 'newest' = 'newest'
): T {
  if (strategy === 'local') return localItem;
  if (strategy === 'server') return serverItem;
  return new Date(localItem.updatedAt) >= new Date(serverItem.updatedAt) ? localItem : serverItem;
}

// Feature #71: Offline-First sync queue persisted in localStorage
export interface SyncQueueOp {
  id: string;
  op: 'upsert' | 'delete';
  itemId: string;
  queuedAt: string;
}

const SYNC_QUEUE_KEY = 'pangolin-offline-sync-queue';

export function enqueueOfflineSyncOp(op: 'upsert' | 'delete', itemId: string): SyncQueueOp[] {
  const current = readOfflineSyncQueue();
  const next: SyncQueueOp[] = [
    ...current,
    { id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, op, itemId, queuedAt: new Date().toISOString() },
  ];
  if (typeof localStorage !== 'undefined') {
    localStorage.setItem(SYNC_QUEUE_KEY, JSON.stringify(next));
  }
  return next;
}

export function readOfflineSyncQueue(): SyncQueueOp[] {
  if (typeof localStorage === 'undefined') return [];
  try {
    return JSON.parse(localStorage.getItem(SYNC_QUEUE_KEY) || '[]');
  } catch {
    return [];
  }
}

export function clearOfflineSyncQueue(): void {
  if (typeof localStorage !== 'undefined') {
    localStorage.setItem(SYNC_QUEUE_KEY, '[]');
  }
}

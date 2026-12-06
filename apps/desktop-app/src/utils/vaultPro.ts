/**
 * Pillar 6 (#151–#160): Desktop App Pro UX utilities
 * Password History, Encrypted Attachments, Nested Folders, Advanced Search Operators,
 * Bulk Actions, System Tray, Auto-Type Sequences, Travel Mode, Emergency Kit & Onboarding.
 */

import { calculateEntropyBits, fuzzyMatch, type VaultItem } from './pangolin';

// #151 Password History
export interface PasswordHistoryEntry {
  pw: string;
  at: string;
}

export function restorePasswordFromHistory(
  currentPassword: string,
  history: PasswordHistoryEntry[],
  index: number,
): { password: string; history: PasswordHistoryEntry[] } | null {
  if (index < 0 || index >= history.length) return null;
  const restored = history[index].pw;
  const nextHistory = [...history];
  if (currentPassword && currentPassword !== restored) {
    nextHistory.push({ pw: currentPassword, at: new Date().toISOString() });
  }
  return { password: restored, history: nextHistory };
}

// #152 Encrypted Attachments (10 MB limit)
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;

export function validateAttachmentSize(bytes: number): { ok: boolean; error?: string } {
  if (bytes <= 0) return { ok: false, error: 'Arquivo vazio' };
  if (bytes > MAX_ATTACHMENT_BYTES) {
    return { ok: false, error: 'Limite máximo de 10 MB por anexo criptografado' };
  }
  return { ok: true };
}

// #153 Nested Folder Tree & Tag Colors
export interface FolderNode {
  name: string;
  fullPath: string;
  children: FolderNode[];
}

export function buildFolderTree(paths: string[]): FolderNode[] {
  const roots: FolderNode[] = [];
  for (const raw of paths) {
    const parts = raw
      .split('/')
      .map((s) => s.trim())
      .filter(Boolean);
    let level = roots;
    let acc = '';
    for (const part of parts) {
      acc = acc ? `${acc}/${part}` : part;
      let node = level.find((n) => n.name === part);
      if (!node) {
        node = { name: part, fullPath: acc, children: [] };
        level.push(node);
      }
      level = node.children;
    }
  }
  return roots;
}

// #154 Advanced Search Operators (is:weak, is:reused, has:totp, tag:<x>, older:90d)
export function filterByAdvancedQuery(items: VaultItem[], query: string, nowMs = Date.now()): VaultItem[] {
  const trimmed = query.trim();
  if (!trimmed) return items;
  const tokens = trimmed.split(/\s+/);

  const pwCounts = new Map<string, number>();
  for (const it of items) {
    pwCounts.set(it.password, (pwCounts.get(it.password) ?? 0) + 1);
  }

  return items.filter((item) => {
    for (const tok of tokens) {
      const lower = tok.toLowerCase();
      if (lower === 'is:weak') {
        if (calculateEntropyBits(item.password) >= 45) return false;
      } else if (lower === 'is:reused') {
        if ((pwCounts.get(item.password) ?? 0) < 2) return false;
      } else if (lower === 'has:totp') {
        if (!item.totpSecret) return false;
      } else if (lower.startsWith('tag:')) {
        const wanted = lower.slice(4);
        if (!item.tags.some((t) => t.toLowerCase() === wanted)) return false;
      } else if (lower.startsWith('older:')) {
        const days = parseInt(lower.slice(6).replace(/d$/, ''), 10);
        if (!Number.isNaN(days)) {
          const ageMs = nowMs - new Date(item.updatedAt).getTime();
          if (ageMs <= days * 86_400_000) return false;
        }
      } else {
        const hay = `${item.title} ${item.username} ${item.domain} ${item.tags.join(' ')}`;
        if (!fuzzyMatch(tok, hay)) return false;
      }
    }
    return true;
  });
}

// #155 Bulk Actions
export function applyBulkTag(items: VaultItem[], selectedIds: Set<string>, tag: string): VaultItem[] {
  const clean = tag.trim();
  if (!clean) return items;
  return items.map((it) => {
    if (!selectedIds.has(it.id) || it.tags.includes(clean)) return it;
    return { ...it, tags: [...it.tags, clean] };
  });
}

// #157 Auto-Type Sequence Parser
export type AutoTypeToken = 'USERNAME' | 'PASSWORD' | 'TOTP' | 'TAB' | 'ENTER' | { literal: string };

export function parseAutoTypeSequence(seq: string): AutoTypeToken[] {
  const out: AutoTypeToken[] = [];
  const regex = /\{(USERNAME|PASSWORD|TOTP|TAB|ENTER)\}/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(seq)) !== null) {
    if (m.index > last) out.push({ literal: seq.slice(last, m.index) });
    out.push(m[1] as AutoTypeToken);
    last = regex.lastIndex;
  }
  if (last < seq.length) out.push({ literal: seq.slice(last) });
  return out;
}

// #158 Travel Mode Filter
export function applyTravelMode(
  items: VaultItem[],
  enabled: boolean,
  hiddenTags: string[] = ['sensitive', 'travel-hide', 'finance'],
): VaultItem[] {
  if (!enabled) return items;
  const set = new Set(hiddenTags.map((t) => t.toLowerCase()));
  return items.filter((it) => !it.tags.some((t) => set.has(t.toLowerCase())));
}

// #159 Printable Emergency Kit HTML
export function generateEmergencyKitHtml(
  accountEmail: string,
  recoveryKey: string,
  syncUrl = ''
): string {
  const safeEmail = accountEmail.replace(/</g, '&lt;');
  const safeKey = recoveryKey.replace(/</g, '&lt;');
  const safeSync = syncUrl.replace(/</g, '&lt;') || 'Cofre local (offline)';
  return `<!doctype html><html><head><meta charset="utf-8"><title>Pangolin Emergency Kit</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:680px;margin:2rem auto;padding:2rem;border:2px solid #111;color:#111}h1{margin-top:0;font-size:1.5rem}pre{font-size:1.05rem;padding:1rem;background:#f4f4f4;border:1px solid #ddd;word-break:break-all}.handwrite{border:1px dashed #666;height:3.2rem;margin:0.5rem 0 1.25rem;padding:0.5rem;font-size:0.8rem;color:#666}@media print{body{margin:0;border-width:1px}}</style></head><body><h1>Pangolin — Kit de Emergência</h1><p><strong>Conta / Cofre:</strong> ${safeEmail}</p><p><strong>Servidor de Sync:</strong> ${safeSync}</p><p><strong>Senha Mestra (anote à caneta após imprimir):</strong></p><div class="handwrite">__________________________________________________________</div><p><strong>Chave de Recuperação (256-bit):</strong></p><pre>${safeKey}</pre><p style="font-size:0.88rem;line-height:1.5">Guarde este documento em local físico seguro. Como o Pangolin não armazena sua senha mestra, esta chave é a única forma de recuperar o acesso ao cofre.</p></body></html>`;
}

// #160 Master Password Onboarding Evaluator
const COMMON_WEAK_PASSWORDS = new Set([
  'password',
  '123456',
  '12345678',
  'qwerty',
  'admin',
  'letmein',
  'pangolin',
  'senha123',
]);

export function evaluateMasterPasswordOnboarding(password: string): {
  acceptable: boolean;
  bits: number;
  reason?: string;
} {
  const bits = calculateEntropyBits(password);
  if (COMMON_WEAK_PASSWORDS.has(password.toLowerCase())) {
    return { acceptable: false, bits, reason: 'Senha muito comum — escolha uma frase secreta única.' };
  }
  if (password.length < 10 || bits < 50) {
    return { acceptable: false, bits, reason: 'Use pelo menos 10 caracteres combinando letras, números e símbolos.' };
  }
  return { acceptable: true, bits };
}

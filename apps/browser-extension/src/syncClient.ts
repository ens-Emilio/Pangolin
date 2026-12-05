import type { SyncStatus } from './vaultMessages';

export interface StoredSyncConfig {
  serverUrl: string;
  authToken: string;
  cursor: number;
  lastSyncedAt?: string;
}

interface StoredSyncItem {
  id: string;
  revision: number;
  updated_at: string;
  deleted: boolean;
  encrypted_blob: string;
}

interface PullResponse {
  items: StoredSyncItem[];
  next_cursor: number;
}

export function normalizeServerUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('URL do servidor de sincronização inválida');
  }
  const isLocal = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocal)) {
    throw new Error('Use HTTPS para servidores remotos (HTTP é permitido apenas em localhost)');
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

export function toSyncStatus(config?: StoredSyncConfig): SyncStatus {
  return {
    serverUrl: config?.serverUrl ?? '',
    hasToken: Boolean(config?.authToken),
    cursor: config?.cursor ?? 0,
    lastSyncedAt: config?.lastSyncedAt,
  };
}

export async function pullEncryptedUpdates(
  config: StoredSyncConfig,
): Promise<{ items: StoredSyncItem[]; nextCursor: number }> {
  const endpoint = `${config.serverUrl}/api/v1/sync?cursor=${encodeURIComponent(String(config.cursor))}`;
  const response = await fetch(endpoint, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${config.authToken}`,
      Accept: 'application/json',
    },
  });
  if (response.status === 401 || response.status === 403) {
    throw new Error('Token de sincronização inválido ou expirado');
  }
  if (!response.ok) {
    const detail = (await response.text().catch(() => '')).trim();
    throw new Error(detail ? `Falha na sincronização (${response.status}): ${detail}` : `Falha na sincronização (${response.status})`);
  }
  const data = (await response.json()) as PullResponse;
  if (!Array.isArray(data.items) || typeof data.next_cursor !== 'number') {
    throw new Error('Resposta inválida do servidor de sincronização');
  }
  return { items: data.items, nextCursor: data.next_cursor };
}

export function mergeSyncedItems(existing: unknown[], updates: StoredSyncItem[]): { items: unknown[]; changed: number } {
  const byId = new Map<string, unknown>();
  const order: string[] = [];
  const anonymous: unknown[] = [];

  for (const item of existing) {
    const id = (item as { id?: unknown })?.id;
    if (typeof id === 'string') {
      if (!byId.has(id)) order.push(id);
      byId.set(id, item);
    } else {
      anonymous.push(item);
    }
  }

  let changed = 0;
  for (const update of updates) {
    if (update.deleted) {
      if (byId.delete(update.id)) changed += 1;
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(update.encrypted_blob);
    } catch {
      continue;
    }
    if (!byId.has(update.id)) order.push(update.id);
    byId.set(update.id, parsed);
    changed += 1;
  }

  const merged = [...anonymous];
  for (const id of order) {
    const item = byId.get(id);
    if (item !== undefined) merged.push(item);
  }
  return { items: merged, changed };
}

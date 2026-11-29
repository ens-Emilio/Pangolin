import { invoke } from '@tauri-apps/api/core';
import {
  buildEncryptedExportPayload,
  formatTotpCode,
  generatePassword,
  type GeneratorOptions,
  type VaultItem,
} from './pangolin';

interface RustLoginPayload {
  Login?: {
    username: string;
    password: string;
    urls: string[];
    totp_secret?: string | null;
    notes?: string | null;
  };
}

interface RustVaultItem {
  id: string;
  title: string;
  payload: RustLoginPayload;
  tags: string[];
  updated_at: string;
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

function mapRustItemToUi(item: RustVaultItem): VaultItem {
  const login = item.payload?.Login;
  return {
    id: item.id,
    title: item.title,
    username: login?.username ?? '',
    domain: login?.urls?.[0] ?? '',
    password: login?.password ?? '',
    totpSecret: login?.totp_secret ?? undefined,
    tags: item.tags ?? [],
    updatedAt: item.updated_at?.slice(0, 10) ?? new Date().toISOString().slice(0, 10),
  };
}

export interface VaultStatus {
  initialized: boolean;
  has_recovery_key: boolean;
  unlocked: boolean;
}

export async function getVaultStatus(): Promise<VaultStatus> {
  if (!isTauriRuntime()) {
    return { initialized: false, has_recovery_key: false, unlocked: false };
  }
  return invoke<VaultStatus>('vault_status');
}

export async function unlockOrCreateVault(
  masterPassword: string
): Promise<{ created: boolean; recoveryKey?: string }> {
  if (!isTauriRuntime()) return { created: true, recoveryKey: 'DEMO-RECOVERY-KEY-LOCAL' };
  try {
    await invoke('unlock_vault', { masterPassword });
    return { created: false };
  } catch (err) {
    const msg = String(err);
    if (msg.includes('not initialized')) {
      const res = await invoke<{ salt_b64: string; recovery_key: string }>('create_vault', {
        masterPassword,
      });
      return { created: true, recoveryKey: res.recovery_key };
    }
    throw err;
  }
}

export async function unlockWithRecoveryKey(
  recoveryKey: string,
  newMasterPassword: string
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('unlock_with_recovery_key', { recoveryKey, newMasterPassword });
}

export async function changeMasterPassword(
  currentMasterPassword: string,
  newMasterPassword: string
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('change_master_password', { currentMasterPassword, newMasterPassword });
}

export async function resetVaultBackend(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('reset_vault');
}

export async function lockVaultBackend(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('lock_vault_cmd');
}

export async function listVaultItems(): Promise<VaultItem[]> {
  if (!isTauriRuntime()) return [];
  const items = await invoke<RustVaultItem[]>('list_items');
  return items.map(mapRustItemToUi);
}

export async function addLoginItem(input: {
  title: string;
  username: string;
  password: string;
  domain: string;
  tags: string[];
  totpSecret?: string;
}): Promise<VaultItem> {
  if (!isTauriRuntime()) {
    return {
      id: `cred-${Date.now()}`,
      title: input.title,
      username: input.username,
      domain: input.domain,
      password: input.password,
      totpSecret: input.totpSecret,
      tags: input.tags,
      updatedAt: new Date().toISOString().slice(0, 10),
    };
  }
  const created = await invoke<RustVaultItem>('add_login_item', {
    title: input.title,
    username: input.username,
    password: input.password,
    url: input.domain,
    folder: null,
    tags: input.tags,
    totpSecret: input.totpSecret ?? null,
  });
  return mapRustItemToUi(created);
}

export async function updateLoginItem(input: {
  id: string;
  title: string;
  username: string;
  password: string;
  domain: string;
  tags: string[];
  totpSecret?: string;
}): Promise<VaultItem> {
  if (!isTauriRuntime()) {
    return {
      id: input.id,
      title: input.title,
      username: input.username,
      domain: input.domain,
      password: input.password,
      totpSecret: input.totpSecret,
      tags: input.tags,
      updatedAt: new Date().toISOString().slice(0, 10),
    };
  }
  const updated = await invoke<RustVaultItem>('update_login_item', {
    id: input.id,
    title: input.title,
    username: input.username,
    password: input.password,
    url: input.domain,
    folder: null,
    tags: input.tags,
    totpSecret: input.totpSecret ?? null,
  });
  return mapRustItemToUi(updated);
}

export async function deleteVaultItem(id: string): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('delete_item', { id });
}

export async function generateStrongPassword(options: GeneratorOptions): Promise<string> {
  if (!isTauriRuntime()) {
    return generatePassword(options);
  }
  try {
    return await invoke<string>('generate_password_cmd', {
      options: {
        length: options.length,
        uppercase: options.uppercase,
        lowercase: options.lowercase,
        digits: options.numbers,
        symbols: options.symbols,
        exclude_ambiguous: options.excludeAmbiguous,
      },
    });
  } catch {
    return generatePassword(options);
  }
}

export async function computeTotpCode(secretBase32: string, nowMs: number): Promise<{ code: string; remainingSec: number }> {
  const period = 30;
  const epochSec = Math.floor(nowMs / 1000);
  const remainingSec = period - (epochSec % period);
  if (!isTauriRuntime()) {
    return formatTotpCode(secretBase32, nowMs);
  }
  try {
    const raw = await invoke<string>('compute_totp_cmd', { secretBase32 });
    const clean = raw.replace(/\s+/g, '');
    return {
      code: clean.length === 6 ? `${clean.slice(0, 3)} ${clean.slice(3)}` : raw,
      remainingSec,
    };
  } catch {
    return formatTotpCode(secretBase32, nowMs);
  }
}

export async function exportEncryptedVaultJson(items: VaultItem[]): Promise<string> {
  if (!isTauriRuntime()) {
    return buildEncryptedExportPayload(items);
  }
  const bundle = await invoke<unknown>('export_encrypted_vault');
  return JSON.stringify(bundle, null, 2);
}

export async function importCsvVault(csv: string): Promise<number> {
  if (!isTauriRuntime()) return 0;
  return invoke<number>('import_csv_cmd', { csv });
}

export async function exportCsvVault(): Promise<string> {
  if (!isTauriRuntime()) return '';
  return invoke<string>('export_csv_cmd');
}

export async function toggleContentProtection(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('toggle_content_protection', { enabled });
}

export async function generatePassphraseCmd(wordCount = 5, separator = '-'): Promise<string> {
  if (!isTauriRuntime()) {
    const words = ['pangolin', 'cipher', 'armor', 'vault', 'quantum', 'shield', 'obsidian', 'zenith'];
    return Array.from({ length: wordCount }, () => words[Math.floor(Math.random() * words.length)]).join(separator);
  }
  return invoke<string>('generate_passphrase_cmd', { wordCount, separator });
}

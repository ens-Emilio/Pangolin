import { invoke } from '@tauri-apps/api/core';
import { formatTotpCode } from '../../../shared/totp';
import passphraseWords from '../../../../crates/vault-core/wordlists/english.txt?raw';
import {
  generatePassword,
  type GeneratorOptions,
  type VaultItem,
} from './pangolin';

interface RustLoginPayload {
  type: 'login';
  data: {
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
  payload: RustLoginPayload | { type: 'secure_note'; data: { content: string } }
    | { type: 'card' | 'totp_seed'; data: unknown };
  tags: string[];
  custom_fields?: string | null;
  password_history?: Array<{ pw: string; at: string }>;
  updated_at: string;
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

function mapRustItemToUi(item: RustVaultItem): VaultItem {
  const login = item.payload?.type === 'login' ? item.payload.data : undefined;
  return {
    id: item.id,
    title: item.title,
    username: login?.username ?? '',
    domain: login?.urls?.[0] ?? '',
    password: login?.password ?? '',
    totpSecret: login?.totp_secret ?? undefined,
    customFields: item.custom_fields ?? undefined,
    secureNote: item.payload?.type === 'secure_note' ? item.payload.data.content : undefined,
    passwordHistory: item.password_history ?? [],
    tags: item.tags ?? [],
    updatedAt: item.updated_at?.slice(0, 10) ?? new Date().toISOString().slice(0, 10),
  };
}

export interface VaultStatus {
  initialized: boolean;
  has_recovery_key: boolean;
  unlocked: boolean;
  storage_error?: string | null;
}

export async function getVaultStatus(): Promise<VaultStatus> {
  if (!isTauriRuntime()) {
    return {
      initialized: false,
      has_recovery_key: false,
      unlocked: false,
      storage_error: 'Abra o Pangolin instalado para acessar o cofre.',
    };
  }
  return invoke<VaultStatus>('vault_status');
}

export async function unlockOrCreateVault(
  masterPassword: string
): Promise<{ created: boolean; recoveryKey?: string }> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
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
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  await invoke('unlock_with_recovery_key', { recoveryKey, newMasterPassword });
}

export async function changeMasterPassword(
  currentMasterPassword: string,
  newMasterPassword: string
): Promise<void> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  await invoke('change_master_password', { currentMasterPassword, newMasterPassword });
}

export async function resetVaultBackend(): Promise<void> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  await invoke('reset_vault');
}

export async function lockVaultBackend(): Promise<void> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  await invoke('lock_vault_cmd');
}

export async function migrateLegacyVaultStorage(): Promise<void> {
  if (!isTauriRuntime()) return;
  const keys = {
    history: 'pangolin-pw-history',
    fields: 'pangolin-custom-fields',
    trash: 'pangolin-trash',
  };
  const legacy = {
    history: localStorage.getItem(keys.history),
    fields: localStorage.getItem(keys.fields),
    trash: localStorage.getItem(keys.trash),
  };
  if (Object.values(legacy).every((value) => value === null)) return;
  await invoke('migrate_legacy_storage', { legacy });
  for (const key of Object.values(keys)) localStorage.removeItem(key);
}

export async function listVaultItems(): Promise<VaultItem[]> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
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
  customFields?: string;
}): Promise<VaultItem> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  const created = await invoke<RustVaultItem>('add_login_item', {
    title: input.title,
    username: input.username,
    password: input.password,
    url: input.domain,
    folder: null,
    tags: input.tags,
    totpSecret: input.totpSecret ?? null,
    customFields: input.customFields ?? null,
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
  customFields?: string;
}): Promise<VaultItem> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  const updated = await invoke<RustVaultItem>('update_login_item', {
    id: input.id,
    title: input.title,
    username: input.username,
    password: input.password,
    url: input.domain,
    folder: null,
    tags: input.tags,
    totpSecret: input.totpSecret ?? null,
    customFields: input.customFields ?? null,
  });
  return mapRustItemToUi(updated);
}

export interface TrashItem {
  id: string;
  title: string;
  deleted_at: string;
}

export async function deleteVaultItem(id: string): Promise<TrashItem> {
  return invoke<TrashItem>('delete_item', { id });
}

export async function listVaultTrash(): Promise<TrashItem[]> {
  return isTauriRuntime() ? invoke<TrashItem[]>('list_trash') : [];
}

export async function restoreVaultItem(id: string): Promise<VaultItem> {
  return mapRustItemToUi(await invoke<RustVaultItem>('restore_item', { id }));
}

export async function emptyVaultTrash(): Promise<void> {
  await invoke('empty_trash');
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
  const raw = await invoke<string>('compute_totp_cmd', { secretBase32, unixTimestampSecs: epochSec });
  return { code: raw.slice(0, 3) + ' ' + raw.slice(3), remainingSec };
}

export async function exportEncryptedVaultJson(): Promise<string> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  const bundle = await invoke<unknown>('export_encrypted_vault');
  return JSON.stringify(bundle, null, 2);
}

export async function importCsvVault(csv: string): Promise<number> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  return invoke<number>('import_csv_cmd', { csv });
}

export async function importEncryptedBackup(
  bundleJson: string,
  backupPassword: string,
): Promise<number> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  return invoke<number>('import_encrypted_backup_cmd', { bundleJson, backupPassword });
}

export async function importExternalVault(
  format: 'bitwarden' | 'keepass' | '1password',
  content: string,
): Promise<number> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  return invoke<number>('import_external_vault_cmd', { format, content });
}

export async function exportCsvVault(): Promise<string> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  return invoke<string>('export_csv_cmd');
}

export async function toggleContentProtection(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) throw new Error('Cofre nativo indisponível');
  await invoke('toggle_content_protection', { enabled });
}

export async function generatePassphraseCmd(wordCount = 8, separator = '-'): Promise<string> {
  if (!isTauriRuntime()) {
    if (!Number.isInteger(wordCount) || wordCount < 3 || wordCount > 16) {
      throw new Error('Word count must be between 3 and 16');
    }
    const words = passphraseWords.trim().split(/\r?\n/);
    if (words.length !== 2048) throw new Error('Invalid passphrase word list');
    const random = crypto.getRandomValues(new Uint16Array(wordCount));
    return Array.from(random, (value) => words[value % words.length]).join(separator);
  }
  return invoke<string>('generate_passphrase_cmd', { wordCount, separator });
}

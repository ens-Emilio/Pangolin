import { invoke } from '@tauri-apps/api/core';

export interface AvailableUpdate {
  version: string;
  notes?: string;
  install: (onProgress?: (pct: number) => void) => Promise<void>;
}

/**
 * Checks GitHub Releases (latest.json) for a newer signed Pangolin AppImage/installer.
 * Safe to call in browser preview mode (returns null when Tauri runtime is absent).
 */
export async function checkForAppUpdate(): Promise<AvailableUpdate | null> {
  if (typeof window === 'undefined' || !('__TAURI_INTERNALS__' in window)) {
    return null;
  }
  try {
    const { check } = await import('@tauri-apps/plugin-updater');
    const update = await check();
    if (!update) return null;

    return {
      version: update.version,
      notes: update.body ?? undefined,
      install: async (onProgress?: (pct: number) => void) => {
        // Always snapshot the encrypted vault on disk before replacing the binary.
        try {
          await invoke<string>('create_rotated_backup', { maxBackups: 10 });
        } catch {
          // Vault may not be initialized yet; continue with update.
        }

        let downloaded = 0;
        let total = 0;
        await update.downloadAndInstall((event) => {
          if (event.event === 'Started') {
            total = event.data.contentLength ?? 0;
            onProgress?.(0);
          } else if (event.event === 'Progress') {
            downloaded += event.data.chunkLength;
            if (total > 0) {
              onProgress?.(Math.min(100, Math.round((downloaded / total) * 100)));
            }
          } else if (event.event === 'Finished') {
            onProgress?.(100);
          }
        });

        const { relaunch } = await import('@tauri-apps/plugin-process');
        await relaunch();
      },
    };
  } catch {
    return null;
  }
}

// Feature #68: Visual Side-by-Side Sync Conflict Resolution Modal

import type { VaultItem } from '../utils/pangolin';

interface ConflictResolverModalProps {
  localItem: VaultItem;
  remoteItem: VaultItem;
  onResolve: (choice: 'local' | 'remote') => void;
  onClose: () => void;
}

export function ConflictResolverModal({
  localItem,
  remoteItem,
  onResolve,
  onClose,
}: ConflictResolverModalProps) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Resolve Sync Conflict"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
    >
      <div className="w-full max-w-2xl rounded-xl border border-neutral-700 bg-neutral-950 p-6 text-neutral-100 shadow-2xl">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold">Sync Conflict — Side-by-Side</h2>
          <button
            type="button"
            onClick={onClose}
            className="rounded px-2 py-1 text-xs text-neutral-400 hover:bg-neutral-800 hover:text-white"
          >
            Esc
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-neutral-800 bg-neutral-900 p-4">
            <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-neutral-400">
              Local Version
            </div>
            <p className="font-medium">{localItem.title}</p>
            <p className="mt-1 text-sm text-neutral-300">{localItem.username}</p>
            <p className="mt-1 truncate text-xs text-neutral-500">{localItem.domain || '—'}</p>
            <button
              type="button"
              onClick={() => onResolve('local')}
              className="mt-4 w-full rounded-md bg-white px-3 py-2 text-xs font-semibold text-black hover:bg-neutral-200"
            >
              Keep Local
            </button>
          </div>

          <div className="rounded-lg border border-neutral-800 bg-neutral-900 p-4">
            <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-neutral-400">
              Server Version
            </div>
            <p className="font-medium">{remoteItem.title}</p>
            <p className="mt-1 text-sm text-neutral-300">{remoteItem.username}</p>
            <p className="mt-1 truncate text-xs text-neutral-500">{remoteItem.domain || '—'}</p>
            <button
              type="button"
              onClick={() => onResolve('remote')}
              className="mt-4 w-full rounded-md border border-neutral-600 px-3 py-2 text-xs font-semibold text-white hover:bg-neutral-800"
            >
              Keep Server
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// Feature #99: Remappable Keyboard Shortcuts

export interface HotkeyMap {
  lockVault: string;
  commandPalette: string;
  newItem: string;
  focusSearch: string;
}

export const DEFAULT_HOTKEYS: HotkeyMap = {
  lockVault: 'Ctrl+L',
  commandPalette: 'Ctrl+Shift+P',
  newItem: 'Ctrl+N',
  focusSearch: 'Ctrl+K',
};

const STORAGE_KEY = 'pangolin.hotkeys.v1';

export function loadHotkeys(): HotkeyMap {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_HOTKEYS };
    return { ...DEFAULT_HOTKEYS, ...JSON.parse(raw) };
  } catch {
    return { ...DEFAULT_HOTKEYS };
  }
}

export function saveHotkeys(map: HotkeyMap): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage quota errors
  }
}

export function matchesHotkey(e: KeyboardEvent, binding: string): boolean {
  const parts = binding.toLowerCase().split('+').map((p) => p.trim());
  const key = parts[parts.length - 1];
  const needCtrl = parts.includes('ctrl') || parts.includes('cmd');
  const needShift = parts.includes('shift');
  const needAlt = parts.includes('alt');

  return (
    (e.ctrlKey || e.metaKey) === needCtrl &&
    e.shiftKey === needShift &&
    e.altKey === needAlt &&
    e.key.toLowerCase() === key
  );
}

interface CommandItem {
  label: string;
  action: () => void;
}

interface CommandPaletteProps {
  query: string;
  setQuery: (q: string) => void;
  commands: CommandItem[];
  onClose: () => void;
}

export function CommandPalette({ query, setQuery, commands, onClose }: CommandPaletteProps) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 pt-24 px-4"
      onClick={onClose}
    >
      <div
        className="pangolin-glass-card w-full max-w-[460px] rounded-[12px] p-4 flex flex-col gap-2"
        onClick={(e) => e.stopPropagation()}
      >
        <input
          type="text"
          autoFocus
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Command Palette (Ctrl+Shift+P)..."
          className="pangolin-input w-full text-[0.9rem]"
        />
        <div className="flex flex-col gap-1 pt-1">
          {commands
            .filter((cmd) => cmd.label.toLowerCase().includes(query.toLowerCase()))
            .map((cmd) => (
              <button
                key={cmd.label}
                type="button"
                onClick={() => {
                  cmd.action();
                  onClose();
                }}
                className="pangolin-glass-row rounded-[6px] px-3 py-2 text-left text-[0.85rem] text-[var(--text)]"
              >
                {cmd.label}
              </button>
            ))}
        </div>
      </div>
    </div>
  );
}

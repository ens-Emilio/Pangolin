import { Check, Copy, RefreshCw } from 'lucide-react';
import { EntropyMeter } from './EntropyMeter';
import { calculateEntropyBits, type GeneratorOptions } from '../utils/pangolin';

interface GeneratorPanelProps {
  generatedPw: string;
  setGeneratedPw: (pw: string) => void;
  genOpts: GeneratorOptions;
  genHistory: string[];
  panelCopied: boolean;
  siteRuleDomain: string;
  setSiteRuleDomain: (domain: string) => void;
  siteRules: Record<string, { length: number; symbols: boolean }>;
  setSiteRules: (rules: Record<string, { length: number; symbols: boolean }>) => void;
  regeneratePassword: (opts?: GeneratorOptions) => Promise<void> | void;
  generateDiceware: () => Promise<void> | void;
  handleCopyPanelText: (text: string) => Promise<void> | void;
  onUseInForm: (pw: string) => void;
  t: {
    generateNew: string;
    copied: string;
    copyPassword: string;
    useInForm: string;
    lengthLabel: string;
    charsUnit: string;
    uppercase: string;
    lowercase: string;
    numbers: string;
    symbols: string;
    excludeAmbiguous: string;
  };
}

export function GeneratorPanel({
  generatedPw,
  setGeneratedPw,
  genOpts,
  genHistory,
  panelCopied,
  siteRuleDomain,
  setSiteRuleDomain,
  siteRules,
  setSiteRules,
  regeneratePassword,
  generateDiceware,
  handleCopyPanelText,
  onUseInForm,
  t,
}: GeneratorPanelProps) {
  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-[1fr_320px]">
      <div className="flex flex-col gap-3">
        <pre className="font-pangolin-mono pangolin-glass-well overflow-x-auto rounded-[8px] p-3 text-[1rem] leading-relaxed text-[var(--text)]">
          <code>{generatedPw}</code>
        </pre>
        <EntropyMeter bits={calculateEntropyBits(generatedPw)} />
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <button
            type="button"
            onClick={() => void regeneratePassword()}
            className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
          >
            <RefreshCw size={14} />
            {t.generateNew}
          </button>
          <button
            type="button"
            onClick={() => void generateDiceware()}
            className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
          >
            Passphrase (Diceware)
          </button>
          <button
            type="button"
            onClick={() => void handleCopyPanelText(generatedPw)}
            className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
            style={
              panelCopied
                ? { color: 'var(--success)', borderColor: 'var(--success)' }
                : undefined
            }
          >
            {panelCopied ? <Check size={14} /> : <Copy size={14} />}
            {panelCopied ? t.copied : t.copyPassword}
          </button>
          <button
            type="button"
            onClick={() => onUseInForm(generatedPw)}
            className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
          >
            {t.useInForm}
          </button>
        </div>
        {genHistory.length > 0 && (
          <div className="pangolin-glass-well rounded-[8px] p-2.5 text-[0.78rem]">
            <div className="mb-1 text-[var(--muted)]">Histórico da sessão ({genHistory.length})</div>
            <div className="flex flex-col gap-1 max-h-[110px] overflow-y-auto">
              {genHistory.map((h) => (
                <button
                  key={h}
                  type="button"
                  onClick={() => setGeneratedPw(h)}
                  className="font-pangolin-mono truncate text-left text-[var(--text)] hover:underline"
                >
                  {h}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="pangolin-glass-well flex flex-col gap-2.5 rounded-[8px] p-3">
        <div className="flex items-center justify-between text-[0.85rem]">
          <label htmlFor="genLength" className="text-[var(--text)]">
            {t.lengthLabel}
          </label>
          <span className="font-pangolin-mono font-semibold text-[var(--text)]">
            {genOpts.length} {t.charsUnit}
          </span>
        </div>
        <input
          id="genLength"
          type="range"
          min={8}
          max={64}
          value={genOpts.length}
          onChange={(e) =>
            void regeneratePassword({ ...genOpts, length: Number(e.target.value) })
          }
          className="accent-[var(--primary)]"
        />

        <div className="grid grid-cols-2 gap-2 pt-1 text-[0.85rem]">
          {[
            { key: 'uppercase', label: t.uppercase },
            { key: 'lowercase', label: t.lowercase },
            { key: 'numbers', label: t.numbers },
            { key: 'symbols', label: t.symbols },
          ].map((opt) => (
            <label
              key={opt.key}
              className="flex cursor-pointer items-center gap-2 text-[var(--text)]"
            >
              <input
                type="checkbox"
                checked={genOpts[opt.key as keyof GeneratorOptions] as boolean}
                onChange={(e) =>
                  void regeneratePassword({
                    ...genOpts,
                    [opt.key]: e.target.checked,
                  })
                }
                className="accent-[var(--primary)]"
              />
              <span>{opt.label}</span>
            </label>
          ))}
        </div>

        <label className="mt-1 flex cursor-pointer items-center gap-2 border-t border-[var(--border-subtle)] pt-2 text-[0.85rem] text-[var(--muted)]">
          <input
            type="checkbox"
            checked={genOpts.excludeAmbiguous}
            onChange={(e) =>
              void regeneratePassword({
                ...genOpts,
                excludeAmbiguous: e.target.checked,
              })
            }
            className="accent-[var(--primary)]"
          />
          <span>{t.excludeAmbiguous}</span>
        </label>
        <div className="flex items-center gap-1.5 border-t border-[var(--border-subtle)] pt-2">
          <input
            type="text"
            value={siteRuleDomain}
            onChange={(e) => setSiteRuleDomain(e.target.value)}
            placeholder="Regra p/ site (ex: banco.com)"
            className="pangolin-input flex-1 py-1 text-[0.78rem]"
          />
          <button
            type="button"
            onClick={() => {
              if (!siteRuleDomain.trim()) return;
              const next = {
                ...siteRules,
                [siteRuleDomain.trim().toLowerCase()]: {
                  length: genOpts.length,
                  symbols: genOpts.symbols,
                },
              };
              setSiteRules(next);
              localStorage.setItem('pangolin-site-rules', JSON.stringify(next));
              setSiteRuleDomain('');
            }}
            className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
          >
            Salvar Regra
          </button>
        </div>
      </div>
    </div>
  );
}

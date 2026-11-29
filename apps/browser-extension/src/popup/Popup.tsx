import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Globe,
  Lock,
  Search,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { extractHostname, formatTotpCode, matchOrigin, type VaultItem, detectPhishingRisk } from '../utils/pangolin';
import { EntropyMeter } from '../components/EntropyMeter';
import { PangolinLogo } from '../components/PangolinLogo';
import '../design-system.css';

const PRESET_TABS = [
  { label: 'github.com (Legítimo)', url: 'https://github.com/login' },
  { label: 'aws.amazon.com (Legítimo)', url: 'https://aws.amazon.com/console' },
  { label: 'githuh.com (Phishing)', url: 'https://githuh.com/login' },
  { label: 'aws-security-verify.net (Phishing)', url: 'https://aws-security-verify.net/auth' },
  { label: 'wikipedia.org (Sem correspondência)', url: 'https://pt.wikipedia.org' },
];

export function Popup({ items }: { items: VaultItem[] }) {
  const [activeTabUrl, setActiveTabUrl] = useState(PRESET_TABS[0].url);
  const [search, setSearch] = useState('');
  const [filledItemId, setFilledItemId] = useState<string | null>(null);
  const [copiedTimer, setCopiedTimer] = useState<{ id: string; seconds: number } | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => { searchRef.current?.focus(); }, []);

  useEffect(() => {
    const interval = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!copiedTimer) return;
    if (copiedTimer.seconds <= 0) { setCopiedTimer(null); return; }
    const t = window.setTimeout(() => setCopiedTimer(prev => prev ? { ...prev, seconds: prev.seconds - 1 } : null), 1000);
    return () => window.clearTimeout(t);
  }, [copiedTimer]);

  const activeHost = extractHostname(activeTabUrl);
  const vaultDomains = useMemo(() => items.map(i => i.domain), [items]);
  const phishingCheck = useMemo(() => detectPhishingRisk(activeTabUrl, vaultDomains), [activeTabUrl, vaultDomains]);

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return items;
    return items.filter(i => i.title.toLowerCase().includes(q) || i.username.toLowerCase().includes(q) || i.domain.toLowerCase().includes(q));
  }, [items, search]);

  const matchedItems = useMemo(() => filteredItems.filter(i => matchOrigin(activeTabUrl, i.domain)), [filteredItems, activeTabUrl]);
  const otherItems = useMemo(() => filteredItems.filter(i => !matchOrigin(activeTabUrl, i.domain)), [filteredItems, activeTabUrl]);
  const filledItem = items.find(i => i.id === filledItemId) ?? null;

  const handleCopy = async (id: string, value: string) => {
    try { await navigator.clipboard?.writeText(value); } catch {}
    setCopiedTimer({ id, seconds: 20 });
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Controls Bar for Simulating Active Browser Tab */}
      <div className="pangolin-glass-card flex flex-wrap items-center justify-between gap-3 rounded-[12px] px-4 py-3">
        <div className="flex flex-col gap-0.5">
          <span className="text-[0.95rem] font-semibold text-[#e6e8ef]">Popup da Extensão (Chrome / Firefox) — 360px × 480px</span>
          <span className="text-[0.85rem] text-[#9aa3b2]">Simule a URL da aba ativa para testar correspondência de origem e alerta de phishing.</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="tabOriginSelect" className="text-[0.85rem] text-[#9aa3b2]">Aba ativa:</label>
          <select id="tabOriginSelect" value={activeTabUrl} onChange={e => { setActiveTabUrl(e.target.value); setFilledItemId(null); }} className="pangolin-input py-1.5 text-[0.85rem]">
            {PRESET_TABS.map(tab => <option key={tab.url} value={tab.url}>{tab.label}</option>)}
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[auto_1fr]">
        {/* EXACT 360x480 POPUP */}
        <div className="flex flex-col items-center gap-2">
          <div data-testid="extension-popup" className="flex h-[480px] w-[360px] flex-col overflow-hidden rounded-[10px] border border-white/[0.14]" style={{ backgroundColor: 'rgba(23, 26, 35, 0.78)', backdropFilter: 'blur(22px) saturate(160%)', WebkitBackdropFilter: 'blur(22px) saturate(160%)', boxShadow: '0 16px 40px rgba(0, 0, 0, 0.58), inset 0 1px 0 rgba(255, 255, 255, 0.16)' }}>
            <div className="flex flex-col gap-2 border-b border-white/[0.1] bg-white/[0.03] p-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2"><PangolinLogo size={18} /><span className="text-[0.95rem] font-bold text-[#e6e8ef]">Pangolin</span></div>
                <span className="truncate font-pangolin-mono text-[0.75rem] text-[#9aa3b2]">{activeHost}</span>
              </div>
              <div className="relative">
                <Search size={14} className="pointer-events-none absolute left-2.5 top-1/2 z-10 -translate-y-1/2 text-[#9aa3b2]" aria-hidden="true" />
                <input ref={searchRef} id="extSearchInput" type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Buscar no cofre..." aria-label="Buscar no popup da extensão" className="pangolin-input w-full py-1.5 pl-8 pr-3 text-[0.85rem]" />
              </div>
            </div>

            <div className="flex flex-1 flex-col gap-3 overflow-y-auto p-3">
              {phishingCheck.suspicious && (
                <div role="alert" data-testid="phishing-alert" className="flex flex-col gap-1.5 rounded-[8px] border border-[#ef4444]/80 bg-[#ef4444]/[0.12] p-2.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.1)]">
                  <div className="flex items-center gap-2 text-[0.85rem] font-semibold text-[#ef4444]"><AlertTriangle size={15} /><span>Alerta de Phishing</span></div>
                  <p className="text-[0.75rem] leading-[1.4] text-[#e6e8ef]">{phishingCheck.reason}</p>
                </div>
              )}

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[0.75rem] font-medium text-[#9aa3b2]">Sugestões para esta aba</span>
                  {matchedItems.length > 0 && <span className="text-[0.75rem] font-medium text-[#3b82f6]">Origem verificada</span>}
                </div>

                {matchedItems.length > 0 ? (
                  <div className="flex flex-col gap-2">
                    {matchedItems.map(item => {
                      const totp = item.totpSecret ? formatTotpCode(item.totpSecret, nowMs) : null;
                      const isCopied = copiedTimer?.id === item.id;
                      const isFilled = filledItemId === item.id;
                      return (
                        <div key={item.id} data-testid="popup-matched-item" className="flex flex-col gap-2 rounded-[8px] border border-[#3b82f6]/75 bg-[#3b82f6]/[0.1] p-2.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.14)]">
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0 flex-1">
                              <p className="truncate text-[0.9rem] font-semibold text-[#e6e8ef]">{item.title}</p>
                              <p className="truncate text-[0.75rem] text-[#9aa3b2]">{item.username} · {item.domain}</p>
                            </div>
                            <button type="button" onClick={() => setFilledItemId(item.id)} className="pangolin-btn pangolin-btn-primary pangolin-btn-sm">{isFilled ? 'Preenchido' : 'Preencher'}</button>
                          </div>
                          <div className="flex items-center justify-between gap-2 border-t border-[#262b38] pt-2">
                            {totp ? (<span className="font-pangolin-mono text-[0.75rem] text-[#e6e8ef]">TOTP {totp.code} <span className="text-[#9aa3b2]">({totp.remainingSec}s)</span></span>) : (<span className="font-pangolin-mono text-[0.75rem] text-[#9aa3b2]">••••••••••</span>)}<button type="button" onClick={() => handleCopy(item.id, item.password)} className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm" style={isCopied ? { color: 'var(--success)', borderColor: 'var(--success)' } : undefined}><Copy size={12} /> {isCopied ? `Copiado (${copiedTimer.seconds}s)` : 'Copiar'}</button></div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="rounded-[8px] border border-[#262b38] bg-[#171a23] px-3 py-2.5 text-[0.75rem] text-[#9aa3b2]">Nenhuma credencial vinculada a <span className="font-pangolin-mono text-[#e6e8ef]">{activeHost}</span>.</div>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <span className="text-[0.75rem] font-medium text-[#9aa3b2]">Outros itens ({otherItems.length})</span>
                {otherItems.length === 0 ? (<p className="text-[0.75rem] text-[#9aa3b2]">Nenhum outro item corresponde à busca.</p>) : (
                  <ul className="flex flex-col gap-1.5">
                    {otherItems.map(item => {
                      const isCopied = copiedTimer?.id === item.id;
                      return (
                        <li key={item.id} className="pangolin-glass-row flex items-center justify-between gap-2 rounded-[8px] px-2.5 py-2">
                          <div className="min-w-0 flex-1"><p className="truncate text-[0.85rem] font-semibold text-[#e6e8ef]">{item.title}</p><p className="truncate text-[0.75rem] text-[#9aa3b2]">{item.username} · {item.domain}</p></div>
                          <button type="button" onClick={() => handleCopy(item.id, item.password)} aria-label={`Copiar senha de ${item.title}`} className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm" style={isCopied ? { color: 'var(--success)', borderColor: 'var(--success)' } : undefined}>{isCopied ? `Copiado (${copiedTimer.seconds}s)` : 'Copiar'}</button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-white/[0.1] bg-white/[0.03] px-3 py-2 text-[0.75rem] text-[#9aa3b2]">
              <span className="inline-flex items-center gap-1 text-[#10b981]"><ShieldCheck size={13} /> Cofre ativo</span>
              <span>360 × 480 px · Liquid Glass</span>
            </div>
          </div>
          <span className="font-pangolin-mono text-[0.75rem] text-[#9aa3b2]">Dimensão fixa: 360px × 480px (blur 26px · saturate 180%)</span>
        </div>

        {/* Simulated Browser Viewport */}
        <div className="pangolin-glass-card flex flex-col overflow-hidden rounded-[12px]">
          <div className="flex items-center gap-2 border-b border-white/[0.09] bg-black/30 px-4 py-2.5">
            <div className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-[#262b38]" /><span className="h-2.5 w-2.5 rounded-full bg-[#262b38]" /><span className="h-2.5 w-2.5 rounded-full bg-[#262b38]" /></div>
            <div className="flex flex-1 items-center gap-2 rounded-[6px] border px-3 py-1 text-[0.85rem" style={{ borderColor: phishingCheck.suspicious ? 'var(--danger)' : 'var(--border)', backgroundColor: '#171a23' }}>
              {phishingCheck.suspicious ? <AlertTriangle size={14} className="shrink-0 text-[#ef4444]" /> : <Lock size={14} className="shrink-0 text-[#10b981]" />}
              <span className="font-pangolin-mono truncate text-[#e6e8ef]">{activeTabUrl}</span>
            </div>
          </div>

          <div className="flex min-h-[430px] flex-col items-center justify-center p-8">
            <div className="flex w-full max-w-[360px] flex-col gap-4 rounded-[10px] border border-[#262b38] bg-[#0f1117] p-6">
              <div className="flex items-center gap-2.5"><Globe size={20} className="text-[#9aa3b2]" /><div><h3 className="text-[1rem] font-semibold text-[#e6e8ef]">Login em {activeHost}</h3><p className="text-[0.75rem] text-[#9aa3b2]">Simulação da página hospedeira</p></div></div>
              <div className="flex flex-col gap-1"><label className="text-[0.8rem] text-[#9aa3b2]">Usuário / E-mail</label><input type="text" readOnly value={filledItem ? filledItem.username : ''} placeholder="Aguardando preenchimento..." className="pangolin-input" /></div>
              <div className="flex flex-col gap-1"><label className="text-[0.8rem] text-[#9aa3b2]">Senha</label><input type="text" readOnly value={filledItem ? '••••••••••••••••••••' : ''} placeholder="••••••••" className="pangolin-input font-pangolin-mono" /></div>
              {filledItem ? (<div className="flex items-center gap-2 text-[0.8rem] text-[#10b981]"><Sparkles size={14} /><span>Credencial "{filledItem.title}" preenchida pelo Popup.</span></div>) : (<p className="text-[0.75rem] text-[#9aa3b2]">{phishingCheck.suspicious ? 'Preenchimento automático desabilitado por divergência de origem.' : 'Clique em "Preencher" no Popup ao lado para testar o autofill.'}</p>)}</div>
          </div>
        </div>
      </div>
    </div>
  );
}

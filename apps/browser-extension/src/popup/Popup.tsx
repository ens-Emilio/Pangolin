import { useEffect, useState, type FormEvent } from 'react';
import { Lock } from 'lucide-react';
import { PangolinLogo } from '../components/PangolinLogo';
import type { TabSuggestions, VaultRequest, VaultResponse } from '../vaultMessages';
import '../design-system.css';

async function request(message: VaultRequest): Promise<VaultResponse> {
  const response: VaultResponse = await chrome.runtime.sendMessage(message);
  if (response.error) throw new Error(response.error);
  return response;
}

export function Popup() {
  const [initialized, setInitialized] = useState<boolean>();
  const [unlocked, setUnlocked] = useState(false);
  const [password, setPassword] = useState('');
  const [archive, setArchive] = useState<File>();
  const [suggestions, setSuggestions] = useState<TabSuggestions>();
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);

  async function refresh() {
    const status = await request({ type: 'STATUS' });
    setInitialized(status.initialized ?? false);
    setUnlocked(status.unlocked ?? false);
    if (status.unlocked) {
      const result = await request({ type: 'LIST_FOR_TAB' });
      setSuggestions(result.suggestions);
    }
  }

  function report(error: unknown) {
    setError(error instanceof Error ? error.message : 'Falha ao acessar o cofre');
  }

  useEffect(() => { void refresh().catch(report); }, []);

  async function unlock(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || (initialized === false && !archive)) return;
    setBusy(true);
    setError('');
    try {
      if (initialized) {
        await request({ type: 'UNLOCK', password });
      } else if (archive) {
        if (archive.size > 16 * 1024 * 1024) throw new Error('Arquivo de cofre maior que 16 MiB');
        await request({ type: 'IMPORT', json: await archive.text(), password });
      }
      setPassword('');
      await refresh();
    } catch (error) {
      report(error);
    } finally {
      setBusy(false);
    }
  }

  async function lock() {
    try {
      await request({ type: 'LOCK' });
      setSuggestions(undefined);
      setUnlocked(false);
      setError('');
    } catch (error) {
      report(error);
    }
  }

  async function fill(itemId: string) {
    if (!suggestions || busy) return;
    setBusy(true);
    setError('');
    try {
      await request({ type: 'FILL', itemId, tabId: suggestions.tabId, origin: suggestions.origin });
      window.close();
    } catch (error) {
      report(error);
    } finally {
      setBusy(false);
    }
  }

  async function copyTotp(itemId: string) {
    if (!suggestions || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const { code } = await request({ type: 'TOTP', itemId, tabId: suggestions.tabId, origin: suggestions.origin });
      if (!code) throw new Error('TOTP indisponível');
      await navigator.clipboard.writeText(code);
      setNotice('Código TOTP copiado.');
    } catch (error) {
      report(error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="grid w-[360px] gap-4 p-4">
      <header className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <PangolinLogo size={22} />
          <h1 className="text-base font-semibold">Pangolin</h1>
        </div>
        {unlocked && (
          <button type="button" onClick={() => void lock()} className="pangolin-btn pangolin-btn-secondary">
            <Lock size={14} /> Bloquear
          </button>
        )}
      </header>
      {initialized === undefined && !error && <p role="status">Carregando cofre…</p>}
      {initialized !== undefined && !unlocked && (
        <form onSubmit={unlock} className="grid gap-3">
          {!initialized && (
            <label className="grid gap-1">
              Backup criptografado do Pangolin
              <input type="file" accept=".json,application/json" required onChange={(event) => setArchive(event.target.files?.[0])} />
            </label>
          )}
          <label className="grid gap-1">
            Senha mestra
            <input type="password" autoComplete="current-password" autoFocus={initialized} required className="pangolin-input"
              value={password} onChange={(event) => setPassword(event.target.value)} />
          </label>
          <button type="submit" disabled={busy} className="pangolin-btn pangolin-btn-primary">
            {initialized ? 'Desbloquear' : 'Importar e desbloquear'}
          </button>
        </form>
      )}
      {unlocked && suggestions && (
        <section aria-label="Credenciais para a página" className="grid gap-2">
          <p className="break-all text-sm text-[var(--muted)]">{suggestions.origin}</p>
          {suggestions.items.length === 0 && <p>Nenhuma credencial corresponde a esta origem.</p>}
          {suggestions.items.map((item) => (
            <div key={item.id} className="flex gap-2">
              <button type="button" disabled={busy} onClick={() => void fill(item.id)}
                className="pangolin-btn pangolin-btn-secondary grow justify-start text-left">
                {item.title}
              </button>
              {item.hasTotp && (
                <button type="button" disabled={busy} onClick={() => void copyTotp(item.id)}
                  className="pangolin-btn pangolin-btn-secondary">
                  Copiar TOTP
                </button>
              )}
            </div>
          ))}
        </section>
      )}
      {notice && <p role="status">{notice}</p>}
      {error && <p role="alert" className="text-sm text-[var(--danger)]">{error}</p>}
    </main>
  );
}

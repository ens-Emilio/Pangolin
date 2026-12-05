import { useEffect, useState, type FormEvent } from 'react';
import { Lock, RefreshCw, Settings, Trash2, Upload } from 'lucide-react';
import { PangolinLogo } from '../components/PangolinLogo';
import type { SyncStatus, TabSuggestions, VaultMode, VaultRequest, VaultResponse } from '../vaultMessages';
import '../design-system.css';

async function request(message: VaultRequest): Promise<VaultResponse> {
  const response: VaultResponse = await chrome.runtime.sendMessage(message);
  if (response.error) throw new Error(response.error);
  return response;
}

async function ensureHostPermission(serverUrl: string): Promise<void> {
  const originPattern = `${new URL(serverUrl).origin}/*`;
  if (!chrome.permissions?.request) return;
  const granted = await chrome.permissions.request({ origins: [originPattern] });
  if (!granted) throw new Error(`Permissão negada para acessar ${originPattern}`);
}

async function ensureNativePermission(): Promise<void> {
  if (!chrome.permissions?.request) return;
  const granted = await chrome.permissions.request({ permissions: ['nativeMessaging'] });
  if (!granted) throw new Error('Permissão Native Messaging negada');
}

export function Popup() {
  const [initialized, setInitialized] = useState<boolean>();
  const [unlocked, setUnlocked] = useState(false);
  const [mode, setMode] = useState<VaultMode>('local');
  const [sync, setSync] = useState<SyncStatus>({ serverUrl: '', hasToken: false, cursor: 0 });
  const [showSettings, setShowSettings] = useState(false);

  const [password, setPassword] = useState('');
  const [archive, setArchive] = useState<File>();
  const [replaceArchive, setReplaceArchive] = useState<File>();
  const [replacePassword, setReplacePassword] = useState('');
  const [serverUrlInput, setServerUrlInput] = useState('');
  const [authTokenInput, setAuthTokenInput] = useState('');

  const [suggestions, setSuggestions] = useState<TabSuggestions>();
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);

  async function refresh() {
    const status = await request({ type: 'STATUS' });
    setInitialized(status.initialized ?? false);
    setUnlocked(status.unlocked ?? false);
    if (status.mode) setMode(status.mode);
    if (status.sync) {
      setSync(status.sync);
      setServerUrlInput((current) => current || status.sync?.serverUrl || '');
    }
    if (status.unlocked) {
      const result = await request({ type: 'LIST_FOR_TAB' });
      setSuggestions(result.suggestions);
    } else {
      setSuggestions(undefined);
    }
  }

  function report(err: unknown) {
    setError(err instanceof Error ? err.message : 'Falha ao acessar o cofre');
  }

  useEffect(() => { void refresh().catch(report); }, []);

  async function unlock(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || (mode === 'local' && initialized === false && !archive)) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      if (mode === 'daemon' || initialized) {
        await request({ type: 'UNLOCK', password });
      } else if (archive) {
        if (archive.size > 16 * 1024 * 1024) throw new Error('Arquivo de cofre maior que 16 MiB');
        await request({ type: 'IMPORT', json: await archive.text(), password });
      }
      setPassword('');
      await refresh();
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  async function lock() {
    setError('');
    setNotice('');
    try {
      await request({ type: 'LOCK' });
      setSuggestions(undefined);
      setUnlocked(false);
    } catch (err) {
      report(err);
    }
  }

  async function fill(itemId: string) {
    if (!suggestions || busy) return;
    setBusy(true);
    setError('');
    try {
      await request({ type: 'FILL', itemId, tabId: suggestions.tabId, origin: suggestions.origin });
      window.close();
    } catch (err) {
      report(err);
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
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  async function syncNow() {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      if (sync.serverUrl) await ensureHostPermission(sync.serverUrl);
      const res = await request({ type: 'SYNC_NOW' });
      if (res.sync) setSync(res.sync);
      setNotice(`Sincronizado (${res.syncedCount ?? 0} alterações aplicadas).`);
      if (unlocked) await refresh();
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  async function saveSync(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await ensureHostPermission(serverUrlInput.trim());
      const saved = await request({
        type: 'SAVE_SYNC_CONFIG',
        serverUrl: serverUrlInput,
        authToken: authTokenInput || undefined,
      });
      if (saved.sync) setSync(saved.sync);
      setAuthTokenInput('');
      if (initialized) {
        const synced = await request({ type: 'SYNC_NOW' });
        if (synced.sync) setSync(synced.sync);
        setNotice(`Servidor salvo e sincronizado (${synced.syncedCount ?? 0} alterações).`);
        if (unlocked) await refresh();
      } else {
        setNotice('Servidor de sincronização salvo.');
      }
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  async function clearSync() {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await request({ type: 'CLEAR_SYNC_CONFIG' });
      if (res.sync) setSync(res.sync);
      setServerUrlInput('');
      setAuthTokenInput('');
      setNotice('Configuração de sincronização removida.');
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  async function switchMode(nextMode: VaultMode) {
    if (busy || nextMode === mode) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      if (nextMode === 'daemon') await ensureNativePermission();
      await request({ type: 'SET_MODE', mode: nextMode });
      setMode(nextMode);
      setNotice(nextMode === 'daemon' ? 'Conectado ao daemon Pangolin.' : 'Modo local (WASM) ativado.');
      await refresh();
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  async function replaceVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !replaceArchive) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      if (replaceArchive.size > 16 * 1024 * 1024) throw new Error('Arquivo de cofre maior que 16 MiB');
      await request({
        type: 'IMPORT',
        json: await replaceArchive.text(),
        password: replacePassword,
        replace: true,
      });
      setReplaceArchive(undefined);
      setReplacePassword('');
      setNotice('Backup substituído e desbloqueado.');
      setShowSettings(false);
      await refresh();
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  async function resetVault() {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await request({ type: 'RESET_VAULT' });
      setSync({ serverUrl: '', hasToken: false, cursor: 0 });
      setServerUrlInput('');
      setAuthTokenInput('');
      setSuggestions(undefined);
      setUnlocked(false);
      setInitialized(false);
      setNotice('Cofre local removido.');
    } catch (err) {
      report(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="grid w-[360px] gap-4 p-4">
      <header className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <PangolinLogo size={22} />
          <h1 className="text-base font-semibold">Pangolin</h1>
        </div>
        <div className="flex items-center gap-1.5">
          {mode === 'local' && sync.hasToken && initialized && (
            <button type="button" disabled={busy} onClick={() => void syncNow()}
              title="Sincronizar agora" className="pangolin-btn pangolin-btn-secondary">
              <RefreshCw size={14} />
            </button>
          )}
          <button type="button" disabled={busy} onClick={() => setShowSettings((v) => !v)}
            title="Configurações" className="pangolin-btn pangolin-btn-secondary">
            <Settings size={14} />
          </button>
          {unlocked && (
            <button type="button" onClick={() => void lock()} className="pangolin-btn pangolin-btn-secondary">
              <Lock size={14} /> Bloquear
            </button>
          )}
        </div>
      </header>

      {showSettings ? (
        <section aria-label="Configurações" className="grid gap-4">
          <div className="grid gap-1.5">
            <span className="text-xs font-medium text-[var(--muted)]">Modo do cofre</span>
            <div className="grid grid-cols-2 gap-2">
              <button type="button" disabled={busy} onClick={() => void switchMode('local')}
                className={`pangolin-btn ${mode === 'local' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'}`}>
                Local (WASM)
              </button>
              <button type="button" disabled={busy} onClick={() => void switchMode('daemon')}
                className={`pangolin-btn ${mode === 'daemon' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'}`}>
                Daemon Desktop
              </button>
            </div>
          </div>

          {mode === 'local' && (
            <>
              <form onSubmit={saveSync} className="grid gap-2">
                <span className="text-xs font-medium text-[var(--muted)]">Sincronização (sync-server)</span>
                <input type="url" required placeholder="https://sync.seudominio.com" className="pangolin-input"
                  value={serverUrlInput} onChange={(e) => setServerUrlInput(e.target.value)} />
                <input type="password" placeholder={sync.hasToken ? 'Token JWT salvo (opcional substituir)' : 'Token JWT Bearer'}
                  className="pangolin-input" value={authTokenInput} onChange={(e) => setAuthTokenInput(e.target.value)} />
                <div className="flex gap-2">
                  <button type="submit" disabled={busy} className="pangolin-btn pangolin-btn-primary grow">
                    Salvar e sincronizar
                  </button>
                  {sync.hasToken && (
                    <button type="button" disabled={busy} onClick={() => void clearSync()}
                      className="pangolin-btn pangolin-btn-secondary" title="Remover servidor">
                      <Trash2 size={14} />
                    </button>
                  )}
                </div>
                {sync.lastSyncedAt && (
                  <p className="text-xs text-[var(--muted)]">
                    Última sincronização: {new Date(sync.lastSyncedAt).toLocaleString()}
                  </p>
                )}
              </form>

              {initialized && (
                <form onSubmit={replaceVault} className="grid gap-2 border-t border-[var(--border)] pt-3">
                  <span className="text-xs font-medium text-[var(--muted)]">Cofre local</span>
                  <input type="file" accept=".json,application/json" required
                    onChange={(e) => setReplaceArchive(e.target.files?.[0])} />
                  <input type="password" required placeholder="Senha mestra do novo backup" className="pangolin-input"
                    value={replacePassword} onChange={(e) => setReplacePassword(e.target.value)} />
                  <div className="flex gap-2">
                    <button type="submit" disabled={busy || !replaceArchive} className="pangolin-btn pangolin-btn-secondary grow">
                      <Upload size={14} /> Substituir backup
                    </button>
                    <button type="button" disabled={busy} onClick={() => void resetVault()}
                      className="pangolin-btn pangolin-btn-secondary" title="Remover cofre local">
                      <Trash2 size={14} />
                    </button>
                  </div>
                </form>
              )}
            </>
          )}
        </section>
      ) : (
        <>
          {initialized === undefined && !error && <p role="status">Carregando cofre…</p>}
          {initialized !== undefined && !unlocked && (
            <form onSubmit={unlock} className="grid gap-3">
              {mode === 'local' && !initialized && (
                <label className="grid gap-1">
                  Backup criptografado do Pangolin
                  <input type="file" accept=".json,application/json" required onChange={(event) => setArchive(event.target.files?.[0])} />
                </label>
              )}
              <label className="grid gap-1">
                Senha mestra {mode === 'daemon' ? '(Daemon)' : ''}
                <input type="password" autoComplete="current-password" autoFocus={initialized || mode === 'daemon'} required className="pangolin-input"
                  value={password} onChange={(event) => setPassword(event.target.value)} />
              </label>
              <button type="submit" disabled={busy} className="pangolin-btn pangolin-btn-primary">
                {mode === 'daemon' || initialized ? 'Desbloquear' : 'Importar e desbloquear'}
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
                  {item.hasTotp && mode === 'local' && (
                    <button type="button" disabled={busy} onClick={() => void copyTotp(item.id)}
                      className="pangolin-btn pangolin-btn-secondary">
                      Copiar TOTP
                    </button>
                  )}
                </div>
              ))}
            </section>
          )}
        </>
      )}

      {notice && <p role="status" className="text-xs text-[var(--muted)]">{notice}</p>}
      {error && <p role="alert" className="text-sm text-[var(--danger)]">{error}</p>}
    </main>
  );
}

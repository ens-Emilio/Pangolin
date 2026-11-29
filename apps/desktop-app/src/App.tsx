import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Moon,
  Palette,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import {
  auditVaultItems,
  calculateEntropyBits,
  formatTotpCode,
  generatePassword,
  type GeneratorOptions,
  type VaultItem,
} from './utils/pangolin';
import {
  addLoginItem,
  computeTotpCode,
  deleteVaultItem,
  exportEncryptedVaultJson,
  generateStrongPassword,
  listVaultItems,
  lockVaultBackend,
  unlockOrCreateVault,
  updateLoginItem,
} from './utils/tauriBridge';
import { EntropyMeter } from './components/EntropyMeter';
import { PangolinLogo } from './components/PangolinLogo';

const APP_VERSION = 'v0.1.0';
const AUTO_LOCK_MS = 5 * 60 * 1000; // 5 minutes of inactivity

type PanelMode = 'none' | 'generator' | 'audit' | 'export' | 'themes';
type BuiltinTheme = 'black' | 'white';

export function App() {
  const [theme, setTheme] = useState<BuiltinTheme>(() => {
    const saved = typeof window !== 'undefined' ? localStorage.getItem('pangolin-theme') : null;
    return saved === 'white' ? 'white' : 'black';
  });

  const [isUnlocked, setIsUnlocked] = useState(false);
  const [items, setItems] = useState<VaultItem[]>([]);
  const [masterPw, setMasterPw] = useState('');
  const [showMasterPw, setShowMasterPw] = useState(false);
  const [authInvalid, setAuthInvalid] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [authStatus, setAuthStatus] = useState<{
    tone: 'warning' | 'danger' | 'success';
    message: string;
  }>({
    tone: 'warning',
    message: 'Cofre bloqueado. Digite sua senha mestre para derivar a chave localmente.',
  });

  const [searchQuery, setSearchQuery] = useState('');
  const [panelMode, setPanelMode] = useState<PanelMode>('none');

  // Form state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [itemTitle, setItemTitle] = useState('');
  const [itemUser, setItemUser] = useState('');
  const [itemDomain, setItemDomain] = useState('');
  const [itemPass, setItemPass] = useState('');
  const [itemTotp, setItemTotp] = useState('');
  const [itemTags, setItemTags] = useState('');
  const [showFormPass, setShowFormPass] = useState(false);
  const [formErrors, setFormErrors] = useState<Record<string, boolean>>({});
  const [formFeedback, setFormFeedback] = useState<string | null>(null);

  // Item row interactive states
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [copiedTimer, setCopiedTimer] = useState<{ id: string; seconds: number } | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [totpCache, setTotpCache] = useState<Record<string, { code: string; remainingSec: number }>>({});

  // Generator state
  const [genOpts, setGenOpts] = useState<GeneratorOptions>({
    length: 24,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
    excludeAmbiguous: true,
  });
  const [generatedPw, setGeneratedPw] = useState(() =>
    generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: true,
    })
  );
  const [panelCopied, setPanelCopied] = useState(false);
  const [encryptedPayload, setEncryptedPayload] = useState('');

  const searchInputRef = useRef<HTMLInputElement>(null);
  const masterPwInputRef = useRef<HTMLInputElement>(null);
  const panelOutputRef = useRef<HTMLElement>(null);

  // Apply Black/White theme
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('pangolin-theme', theme);
  }, [theme]);

  // Scroll #panelOutput into view when opened
  useEffect(() => {
    if (panelMode !== 'none') {
      window.setTimeout(() => {
        panelOutputRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }, 40);
    }
  }, [panelMode]);

  // Refresh encrypted export payload when export panel is open
  useEffect(() => {
    if (panelMode === 'export' && isUnlocked) {
      exportEncryptedVaultJson(items)
        .then(setEncryptedPayload)
        .catch(() => {});
    }
  }, [panelMode, items, isUnlocked]);

  // Live TOTP clock
  useEffect(() => {
    const interval = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(interval);
  }, []);

  // Refresh TOTP codes via Tauri backend
  useEffect(() => {
    if (!isUnlocked) return;
    const withTotp = items.filter((i) => i.totpSecret);
    if (withTotp.length === 0) return;
    let cancelled = false;
    Promise.all(
      withTotp.map(async (item) => {
        const res = await computeTotpCode(item.totpSecret!, nowMs);
        return [item.id, res] as const;
      })
    ).then((entries) => {
      if (!cancelled) {
        setTotpCache(Object.fromEntries(entries));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [items, nowMs, isUnlocked]);

  // Clipboard 20s countdown timer
  useEffect(() => {
    if (!copiedTimer) return;
    if (copiedTimer.seconds <= 0) {
      navigator.clipboard?.writeText('').catch(() => {});
      setCopiedTimer(null);
      return;
    }
    const timer = window.setTimeout(() => {
      setCopiedTimer((prev) => (prev ? { ...prev, seconds: prev.seconds - 1 } : null));
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [copiedTimer]);

  const lockVault = async (reason?: string) => {
    await lockVaultBackend().catch(() => {});
    setIsUnlocked(false);
    setItems([]);
    setMasterPw('');
    setShowMasterPw(false);
    setSearchQuery('');
    setPanelMode('none');
    setRevealedIds({});
    setConfirmDeleteId(null);
    setCopiedTimer(null);
    setItemPass('');
    setShowFormPass(false);
    setAuthInvalid(false);
    setAuthStatus({
      tone: 'warning',
      message: reason ?? 'Cofre bloqueado e memória sensível limpa. Digite a senha mestre.',
    });
    window.setTimeout(() => masterPwInputRef.current?.focus(), 40);
  };

  // Inactivity auto-lock (5 minutes)
  useEffect(() => {
    if (!isUnlocked) return;
    let timer = window.setTimeout(() => {
      void lockVault('Cofre bloqueado automaticamente por inatividade (5 min).');
    }, AUTO_LOCK_MS);

    const resetTimer = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        void lockVault('Cofre bloqueado automaticamente por inatividade (5 min).');
      }, AUTO_LOCK_MS);
    };

    const events = ['mousemove', 'keydown', 'mousedown', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    return () => {
      window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, [isUnlocked]);

  // Global keyboard shortcuts
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const isMod = e.ctrlKey || e.metaKey;
      if (isUnlocked && isMod && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (isUnlocked && isMod && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        void lockVault();
      } else if (isUnlocked && e.key === 'Escape' && panelMode !== 'none') {
        e.preventDefault();
        setPanelMode('none');
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isUnlocked, panelMode]);

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (masterPw.trim().length < 4) {
      setAuthInvalid(true);
      setAuthStatus({
        tone: 'danger',
        message: 'Senha mestre inválida. Use pelo menos 4 caracteres.',
      });
      return;
    }

    setAuthBusy(true);
    setAuthInvalid(false);
    setAuthStatus({
      tone: 'warning',
      message: 'Derivando chave com Argon2id...',
    });

    try {
      await unlockOrCreateVault(masterPw);
      const loaded = await listVaultItems();
      setItems(loaded);
      setAuthStatus({
        tone: 'success',
        message: 'Chave derivada. Cofre desbloqueado.',
      });
      setIsUnlocked(true);
      setMasterPw('');
    } catch {
      setAuthInvalid(true);
      setAuthStatus({
        tone: 'danger',
        message: 'Senha mestre incorreta. Tente novamente.',
      });
    } finally {
      setAuthBusy(false);
    }
  };

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.username.toLowerCase().includes(q) ||
        item.domain.toLowerCase().includes(q) ||
        item.tags.some((t) => t.toLowerCase().includes(q))
    );
  }, [items, searchQuery]);

  const auditSummary = useMemo(() => auditVaultItems(items), [items]);

  const handleCopyPassword = async (id: string, password: string) => {
    try {
      await navigator.clipboard?.writeText(password);
    } catch {
      // Clipboard API may be restricted
    }
    setCopiedTimer({ id, seconds: 20 });
  };

  const handleCopyPanelText = async (text: string) => {
    try {
      await navigator.clipboard?.writeText(text);
    } catch {
      // Ignore restricted clipboard
    }
    setPanelCopied(true);
    window.setTimeout(() => setPanelCopied(false), 2000);
  };

  const handleDownloadBackup = () => {
    const blob = new Blob([encryptedPayload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'pangolin-vault-backup.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const regeneratePassword = async (nextOpts: GeneratorOptions = genOpts) => {
    setGenOpts(nextOpts);
    const pw = await generateStrongPassword(nextOpts);
    setGeneratedPw(pw);
  };

  const handleFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const errors: Record<string, boolean> = {
      title: !itemTitle.trim(),
      username: !itemUser.trim(),
      domain: !itemDomain.trim(),
      password: !itemPass.trim(),
    };
    setFormErrors(errors);

    if (Object.values(errors).some(Boolean)) {
      setFormFeedback('Preencha os campos obrigatórios destacados em vermelho.');
      return;
    }

    const parsedTags = itemTags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    try {
      if (editingId) {
        const updated = await updateLoginItem({
          id: editingId,
          title: itemTitle.trim(),
          username: itemUser.trim(),
          domain: itemDomain.trim(),
          password: itemPass,
          totpSecret: itemTotp.trim() || undefined,
          tags: parsedTags,
        });
        setItems((prev) => prev.map((it) => (it.id === editingId ? updated : it)));
        setFormFeedback('Credencial atualizada com sucesso.');
      } else {
        const created = await addLoginItem({
          title: itemTitle.trim(),
          username: itemUser.trim(),
          domain: itemDomain.trim(),
          password: itemPass,
          totpSecret: itemTotp.trim() || undefined,
          tags: parsedTags,
        });
        setItems((prev) => [created, ...prev]);
        setFormFeedback('Credencial salva no cofre.');
      }

      setEditingId(null);
      setItemTitle('');
      setItemUser('');
      setItemDomain('');
      setItemPass('');
      setItemTotp('');
      setItemTags('');
      setShowFormPass(false);
      setFormErrors({});
      window.setTimeout(() => setFormFeedback(null), 3000);
    } catch (err) {
      setFormFeedback(`Erro ao salvar credencial: ${String(err)}`);
    }
  };

  const handleDeleteItem = async (id: string) => {
    try {
      await deleteVaultItem(id);
      setItems((prev) => prev.filter((item) => item.id !== id));
      if (editingId === id) {
        handleResetForm();
      }
      setConfirmDeleteId(null);
    } catch (err) {
      setFormFeedback(`Erro ao excluir credencial: ${String(err)}`);
    }
  };

  const handleLoadForEdit = (item: VaultItem) => {
    setEditingId(item.id);
    setItemTitle(item.title);
    setItemUser(item.username);
    setItemDomain(item.domain);
    setItemPass(item.password);
    setItemTotp(item.totpSecret ?? '');
    setItemTags(item.tags.join(', '));
    setFormErrors({});
    setFormFeedback(null);
  };

  const handleResetForm = () => {
    setEditingId(null);
    setItemTitle('');
    setItemUser('');
    setItemDomain('');
    setItemPass('');
    setItemTotp('');
    setItemTags('');
    setFormErrors({});
    setFormFeedback(null);
  };

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      {!isUnlocked ? (
        /* AUTH VIEW */
        <div className="flex min-h-screen flex-col items-center justify-center px-4 py-16">
          <div className="mb-4 flex items-center gap-2">
            <button
              type="button"
              onClick={() => setTheme(theme === 'black' ? 'white' : 'black')}
              className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
              aria-label="Alternar tema Black/White"
            >
              {theme === 'black' ? <Sun size={14} /> : <Moon size={14} />}
              {theme === 'black' ? 'Modo White' : 'Modo Black'}
            </button>
          </div>

          <form
            onSubmit={handleUnlockSubmit}
            className="pangolin-glass-card mx-auto flex w-full max-w-[420px] flex-col gap-[10px] rounded-[12px] p-[18px]"
            noValidate
          >
            <div className="flex items-center justify-between pb-1">
              <div className="flex items-center gap-3">
                <PangolinLogo size={32} className="text-[var(--text)]" />
                <div>
                  <h1 className="text-[1.35rem] font-bold leading-[1.25] text-[var(--text)]">
                    Pangolin Vault
                  </h1>
                  <p className="text-[0.85rem] leading-[1.45] text-[var(--muted)]">
                    Zero-Knowledge · Criptografia Local
                  </p>
                </div>
              </div>
              <span className="font-pangolin-mono text-[0.72rem] text-[var(--muted)]">
                {APP_VERSION}
              </span>
            </div>

            <div className="flex flex-col gap-1.5 pt-1">
              <label htmlFor="masterPw" className="text-[0.85rem] font-medium text-[var(--text)]">
                Senha Mestre
              </label>
              <div className="relative flex items-center">
                <input
                  ref={masterPwInputRef}
                  id="masterPw"
                  type={showMasterPw ? 'text' : 'password'}
                  value={masterPw}
                  onChange={(e) => {
                    setMasterPw(e.target.value);
                    if (authInvalid) setAuthInvalid(false);
                  }}
                  placeholder="Digite sua senha mestre"
                  aria-invalid={authInvalid ? 'true' : 'false'}
                  className={`pangolin-input w-full pr-10 ${showMasterPw ? 'font-pangolin-mono' : ''}`}
                  autoFocus
                  disabled={authBusy}
                />
                <button
                  type="button"
                  onClick={() => setShowMasterPw((v) => !v)}
                  aria-label={showMasterPw ? 'Ocultar senha mestre' : 'Revelar senha mestre'}
                  className="absolute right-2 z-10 rounded p-1.5 text-[var(--muted)] transition-colors hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--border-focus)]"
                >
                  {showMasterPw ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            <p
              id="authStatus"
              role="status"
              className="text-[0.85rem] leading-[1.45]"
              style={{
                color:
                  authStatus.tone === 'danger'
                    ? 'var(--danger)'
                    : authStatus.tone === 'success'
                      ? 'var(--success)'
                      : 'var(--warning)',
              }}
            >
              {authStatus.message}
            </p>

            <div className="flex items-center gap-2 pt-1">
              <button
                type="submit"
                disabled={authBusy}
                className="pangolin-btn pangolin-btn-primary w-full"
              >
                <KeyRound size={16} />
                {authBusy ? 'Desbloqueando...' : 'Desbloquear'}
              </button>
            </div>
            <p className="text-center text-[0.75rem] text-[var(--muted)]">
              Pressione Enter para desbloquear · Argon2id + XChaCha20-Poly1305
            </p>
          </form>
        </div>
      ) : (
        /* VAULT VIEW */
        <div className="flex min-h-screen flex-col">
          {/* .topbar: 56px fixed height, Liquid Glass bar */}
          <header className="pangolin-glass-bar sticky top-0 z-30 flex min-h-[56px] flex-wrap items-center justify-between gap-3 border-b px-5 py-2">
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2.5">
                <PangolinLogo size={26} className="text-[var(--text)]" />
                <span className="brand text-[1.1rem] font-bold leading-[1.3] tracking-[0.01em] text-[var(--text)]">
                  Pangolin
                </span>
                <span className="font-pangolin-mono text-[0.7rem] text-[var(--muted)]">
                  {APP_VERSION}
                </span>
              </div>
              <span aria-hidden="true" className="text-[var(--border)]">
                |
              </span>
              <span className="inline-flex items-center gap-1.5 text-[0.75rem] font-medium text-[var(--success)]">
                <ShieldCheck size={14} />
                Cofre sincronizado
              </span>
            </div>

            <div className="flex flex-1 flex-wrap items-center justify-end gap-2.5">
              <div className="relative min-w-[240px] flex-1 sm:max-w-[300px] sm:flex-initial">
                <Search
                  size={15}
                  className="pointer-events-none absolute left-3 top-1/2 z-10 -translate-y-1/2 text-[var(--muted)]"
                  aria-hidden="true"
                />
                <input
                  ref={searchInputRef}
                  id="searchInput"
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Buscar credenciais (Ctrl+K)"
                  aria-label="Buscar credenciais no cofre"
                  className="pangolin-input w-full py-[7px] pl-9 pr-8 text-[0.85rem]"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => {
                      setSearchQuery('');
                      searchInputRef.current?.focus();
                    }}
                    aria-label="Limpar busca"
                    className="absolute right-2 top-1/2 z-10 -translate-y-1/2 rounded p-1 text-[var(--muted)] hover:bg-[var(--secondary-hover)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--border-focus)]"
                  >
                    <X size={13} />
                  </button>
                )}
              </div>

              <div className="actions flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPanelMode((m) => (m === 'audit' ? 'none' : 'audit'))}
                  aria-pressed={panelMode === 'audit'}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'audit' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  Auditoria
                </button>
                <button
                  type="button"
                  onClick={() => setPanelMode((m) => (m === 'generator' ? 'none' : 'generator'))}
                  aria-pressed={panelMode === 'generator'}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'generator' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  Gerador
                </button>
                <button
                  type="button"
                  onClick={() => setPanelMode((m) => (m === 'export' ? 'none' : 'export'))}
                  aria-pressed={panelMode === 'export'}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'export' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  Exportar
                </button>
                <button
                  type="button"
                  onClick={() => setPanelMode((m) => (m === 'themes' ? 'none' : 'themes'))}
                  aria-pressed={panelMode === 'themes'}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'themes' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  <Palette size={13} />
                  Temas
                </button>
                <button
                  type="button"
                  onClick={() => void lockVault()}
                  className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                >
                  <Lock size={13} />
                  Bloquear
                </button>
              </div>
            </div>
          </header>

          {/* Main Grid: 320px 1fr on >= 768px, gap 16px, padding 20px */}
          <main className="grid grid-cols-1 gap-4 p-5 md:grid-cols-[320px_1fr]">
            {/* Left Column: Add / Edit Credential Card */}
            <section
              aria-labelledby="form-heading"
              className="pangolin-glass-card flex flex-col gap-[10px] self-start rounded-[12px] p-[18px]"
            >
              <div className="flex items-center justify-between">
                <h2 id="form-heading" className="text-[1.1rem] font-bold leading-[1.3] text-[var(--text)]">
                  {editingId ? 'Editar Credencial' : 'Nova Credencial'}
                </h2>
                {editingId && (
                  <button
                    type="button"
                    onClick={handleResetForm}
                    className="text-[0.75rem] font-medium text-[var(--muted)] hover:text-[var(--text)]"
                  >
                    Cancelar edição
                  </button>
                )}
              </div>

              <form onSubmit={handleFormSubmit} className="flex flex-col gap-[10px]" noValidate>
                <div className="flex flex-col gap-1">
                  <label htmlFor="itemTitle" className="text-[0.85rem] text-[var(--muted)]">
                    Título
                  </label>
                  <input
                    id="itemTitle"
                    type="text"
                    value={itemTitle}
                    onChange={(e) => {
                      setItemTitle(e.target.value);
                      setFormErrors((prev) => ({ ...prev, title: false }));
                    }}
                    placeholder="Ex: GitHub Enterprise"
                    aria-invalid={formErrors.title ? 'true' : 'false'}
                    className="pangolin-input"
                  />
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemUser" className="text-[0.85rem] text-[var(--muted)]">
                    Usuário ou E-mail
                  </label>
                  <input
                    id="itemUser"
                    type="text"
                    value={itemUser}
                    onChange={(e) => {
                      setItemUser(e.target.value);
                      setFormErrors((prev) => ({ ...prev, username: false }));
                    }}
                    placeholder="dev@empresa.com"
                    aria-invalid={formErrors.username ? 'true' : 'false'}
                    className="pangolin-input"
                  />
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemDomain" className="text-[0.85rem] text-[var(--muted)]">
                    Domínio / Origem
                  </label>
                  <input
                    id="itemDomain"
                    type="text"
                    value={itemDomain}
                    onChange={(e) => {
                      setItemDomain(e.target.value);
                      setFormErrors((prev) => ({ ...prev, domain: false }));
                    }}
                    placeholder="github.com"
                    aria-invalid={formErrors.domain ? 'true' : 'false'}
                    className="pangolin-input"
                  />
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemPass" className="text-[0.85rem] text-[var(--muted)]">
                    Senha
                  </label>
                  <div className="input-group relative flex items-center">
                    <input
                      id="itemPass"
                      type={showFormPass ? 'text' : 'password'}
                      value={itemPass}
                      onChange={(e) => {
                        setItemPass(e.target.value);
                        setFormErrors((prev) => ({ ...prev, password: false }));
                      }}
                      placeholder="••••••••••••"
                      aria-invalid={formErrors.password ? 'true' : 'false'}
                      className={`pangolin-input w-full pr-[72px] ${showFormPass ? 'font-pangolin-mono' : ''}`}
                    />
                    <div className="absolute right-1.5 z-10 flex items-center gap-0.5">
                      <button
                        type="button"
                        onClick={() => setShowFormPass((v) => !v)}
                        aria-label={showFormPass ? 'Ocultar senha do formulário' : 'Revelar senha do formulário'}
                        className="rounded p-1.5 text-[var(--muted)] hover:bg-[var(--secondary-hover)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--border-focus)]"
                      >
                        {showFormPass ? <EyeOff size={15} /> : <Eye size={15} />}
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          const next = await generateStrongPassword(genOpts);
                          setItemPass(next);
                          setShowFormPass(true);
                          setFormErrors((prev) => ({ ...prev, password: false }));
                        }}
                        aria-label="Gerar senha forte para o formulário"
                        title="Gerar senha forte"
                        className="rounded p-1.5 text-[var(--text)] hover:bg-[var(--secondary-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--border-focus)]"
                      >
                        <RefreshCw size={15} />
                      </button>
                    </div>
                  </div>
                  {itemPass && (
                    <div className="pt-1">
                      <EntropyMeter bits={calculateEntropyBits(itemPass)} />
                    </div>
                  )}
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemTotp" className="text-[0.85rem] text-[var(--muted)]">
                    Segredo TOTP (opcional)
                  </label>
                  <input
                    id="itemTotp"
                    type="text"
                    value={itemTotp}
                    onChange={(e) => setItemTotp(e.target.value)}
                    placeholder="JBSWY3DPEHPK3PXP"
                    className="pangolin-input font-pangolin-mono text-[0.85rem]"
                  />
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemTags" className="text-[0.85rem] text-[var(--muted)]">
                    Tags (separadas por vírgula)
                  </label>
                  <input
                    id="itemTags"
                    type="text"
                    value={itemTags}
                    onChange={(e) => setItemTags(e.target.value)}
                    placeholder="infra, trabalho"
                    className="pangolin-input"
                  />
                </div>

                {formFeedback && (
                  <p
                    role="status"
                    className="text-[0.85rem]"
                    style={{
                      color: Object.values(formErrors).some(Boolean) ? 'var(--danger)' : 'var(--success)',
                    }}
                  >
                    {formFeedback}
                  </p>
                )}

                <div className="flex items-center gap-2 pt-1">
                  <button type="submit" className="pangolin-btn pangolin-btn-primary flex-1">
                    {editingId ? 'Atualizar Credencial' : 'Salvar Credencial'}
                  </button>
                  <button
                    type="button"
                    onClick={handleResetForm}
                    className="pangolin-btn pangolin-btn-secondary"
                  >
                    Limpar
                  </button>
                </div>
              </form>
            </section>

            {/* Right Column: Credential List Card */}
            <section
              aria-labelledby="vault-list-heading"
              className="pangolin-glass-card flex min-w-0 flex-col gap-[10px] rounded-[12px] p-[18px]"
            >
              <div className="flex items-center justify-between gap-2">
                <h2 id="vault-list-heading" className="text-[1.1rem] font-bold leading-[1.3] text-[var(--text)]">
                  Cofre de Credenciais
                </h2>
                <span className="font-pangolin-mono text-[0.75rem] text-[var(--muted)]">
                  {filteredItems.length} {filteredItems.length === 1 ? 'item' : 'itens'}
                </span>
              </div>

              {filteredItems.length === 0 ? (
                <div className="pangolin-glass-well flex flex-col items-center justify-center gap-3 rounded-[8px] px-6 py-12 text-center">
                  <p className="text-[0.95rem] font-medium text-[var(--text)]">
                    Nenhuma credencial encontrada
                  </p>
                  <p className="text-[0.85rem] text-[var(--muted)]">
                    {searchQuery
                      ? `Nenhum item corresponde a "${searchQuery}".`
                      : 'Adicione sua primeira credencial no formulário ao lado.'}
                  </p>
                  {searchQuery && (
                    <button
                      type="button"
                      onClick={() => setSearchQuery('')}
                      className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                    >
                      Limpar busca
                    </button>
                  )}
                </div>
              ) : (
                <ul className="flex flex-col gap-2.5" data-testid="vault-item-list">
                  {filteredItems.map((item) => {
                    const isRevealed = !!revealedIds[item.id];
                    const isCopied = copiedTimer?.id === item.id;
                    const isConfirmingDelete = confirmDeleteId === item.id;
                    const totp = item.totpSecret
                      ? (totpCache[item.id] ?? formatTotpCode(item.totpSecret, nowMs))
                      : null;

                    return (
                      <li
                        key={item.id}
                        className="item-row pangolin-glass-row flex flex-wrap items-center justify-between gap-3 rounded-[10px] px-3 py-2.5"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => handleLoadForEdit(item)}
                              className="truncate text-left text-[0.95rem] font-semibold text-[var(--text)] hover:underline focus-visible:outline-none focus-visible:underline"
                              title="Clique para editar credencial"
                            >
                              {item.title}
                            </button>
                            {item.tags.map((tag) => (
                              <span
                                key={tag}
                                className="rounded-[6px] border border-[var(--border)] bg-[var(--secondary)] px-1.5 py-0.5 text-[0.75rem] font-medium leading-[1.2] text-[var(--muted)]"
                              >
                                {tag}
                              </span>
                            ))}
                          </div>

                          <p className="truncate text-[0.85rem] leading-[1.45] text-[var(--muted)]">
                            {item.username} <span aria-hidden="true">·</span> {item.domain}
                          </p>

                          <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[0.75rem]">
                            <div className="flex items-center gap-1.5">
                              <span className="font-pangolin-mono text-[var(--text)]">
                                {isRevealed ? item.password : '••••••••••••'}
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  setRevealedIds((prev) => ({
                                    ...prev,
                                    [item.id]: !prev[item.id],
                                  }))
                                }
                                aria-label={
                                  isRevealed
                                    ? `Ocultar senha de ${item.title}`
                                    : `Revelar senha de ${item.title}`
                                }
                                className="rounded p-1 text-[var(--muted)] hover:bg-[var(--secondary-hover)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--border-focus)]"
                              >
                                {isRevealed ? <EyeOff size={13} /> : <Eye size={13} />}
                              </button>
                            </div>

                            {totp && (
                              <div className="flex items-center gap-1.5 text-[var(--muted)]">
                                <span>TOTP</span>
                                <span className="font-pangolin-mono font-semibold text-[var(--text)]">
                                  {totp.code}
                                </span>
                                <span className="font-pangolin-mono text-[var(--muted)]">
                                  ({totp.remainingSec}s)
                                </span>
                              </div>
                            )}
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-2">
                          <button
                            type="button"
                            onClick={() => handleCopyPassword(item.id, item.password)}
                            aria-label={`Copiar senha de ${item.title}`}
                            className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                            style={
                              isCopied
                                ? {
                                    color: 'var(--success)',
                                    borderColor: 'var(--success)',
                                  }
                                : undefined
                            }
                          >
                            {isCopied ? <Check size={13} /> : <Copy size={13} />}
                            {isCopied ? `Copiado (${copiedTimer.seconds}s)` : 'Copiar Senha'}
                          </button>

                          {isConfirmingDelete ? (
                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => void handleDeleteItem(item.id)}
                                aria-label={`Confirmar exclusão de ${item.title}`}
                                className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                              >
                                Confirmar
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                              >
                                Cancelar
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(item.id)}
                              aria-label={`Excluir ${item.title}`}
                              className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                            >
                              <Trash2 size={13} />
                              Excluir
                            </button>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>

            {/* Dynamic Output Panel (#panelOutput) */}
            {panelMode !== 'none' && (
              <section
                ref={panelOutputRef}
                id="panelOutput"
                aria-label="Painel de ferramentas e configurações"
                className="pangolin-glass-card col-span-full flex flex-col gap-3 rounded-[12px] p-[18px]"
              >
                <div className="flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
                  <h3 className="text-[1.1rem] font-bold leading-[1.3] text-[var(--text)]">
                    {panelMode === 'generator' && 'Gerador de Senhas Criptográfico'}
                    {panelMode === 'audit' && 'Auditoria de Segurança do Cofre'}
                    {panelMode === 'export' && 'Backup Criptografado (Zero-Knowledge JSON)'}
                    {panelMode === 'themes' && 'Aparência & Temas Personalizados'}
                  </h3>
                  <button
                    type="button"
                    onClick={() => setPanelMode('none')}
                    className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                  >
                    <X size={13} />
                    Fechar (Esc)
                  </button>
                </div>

                {panelMode === 'themes' && (
                  <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                    <div className="pangolin-glass-well flex flex-col gap-3 rounded-[8px] p-4">
                      <h4 className="text-[0.95rem] font-semibold text-[var(--text)]">
                        Paleta Padrão (Black or White)
                      </h4>
                      <p className="text-[0.82rem] text-[var(--muted)]">
                        Alterne entre o modo monocromático escuro (Black) e claro (White).
                      </p>
                      <div className="flex flex-wrap gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => setTheme('black')}
                          aria-pressed={theme === 'black'}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'black' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          <Moon size={14} />
                          Black
                        </button>
                        <button
                          type="button"
                          onClick={() => setTheme('white')}
                          aria-pressed={theme === 'white'}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'white' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          <Sun size={14} />
                          White
                        </button>
                      </div>
                    </div>

                    <div className="pangolin-glass-well flex flex-col justify-between gap-3 rounded-[8px] p-4">
                      <div className="flex flex-col gap-1.5">
                        <h4 className="text-[0.95rem] font-semibold text-[var(--text)]">
                          Temas Personalizados
                        </h4>
                        <p className="text-[0.82rem] text-[var(--muted)]">
                          Nenhum tema personalizado configurado no momento. Esta área está pronta
                          para importar e aplicar novos temas personalizados futuramente.
                        </p>
                      </div>
                      <div className="rounded-[6px] border border-dashed border-[var(--border)] px-3 py-2.5 text-center text-[0.78rem] text-[var(--muted)]">
                        Slot de Temas Personalizados (em breve)
                      </div>
                    </div>
                  </div>
                )}

                {panelMode === 'generator' && (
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
                          Gerar Nova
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
                          {panelCopied ? 'Copiado' : 'Copiar Senha'}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setItemPass(generatedPw);
                            setShowFormPass(true);
                          }}
                          className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                        >
                          Usar no Formulário
                        </button>
                      </div>
                    </div>

                    <div className="pangolin-glass-well flex flex-col gap-2.5 rounded-[8px] p-3">
                      <div className="flex items-center justify-between text-[0.85rem]">
                        <label htmlFor="genLength" className="text-[var(--text)]">
                          Comprimento
                        </label>
                        <span className="font-pangolin-mono font-semibold text-[var(--text)]">
                          {genOpts.length} caracteres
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
                          { key: 'uppercase', label: 'Maiúsculas (A–Z)' },
                          { key: 'lowercase', label: 'Minúsculas (a–z)' },
                          { key: 'numbers', label: 'Números (0–9)' },
                          { key: 'symbols', label: 'Símbolos (!@#)' },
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
                        <span>
                          Excluir caracteres ambíguos (<span className="font-pangolin-mono">0/O, 1/l/I</span>)
                        </span>
                      </label>
                    </div>
                  </div>
                )}

                {panelMode === 'audit' && (
                  <div className="flex flex-col gap-3">
                    <div className="pangolin-glass-well flex flex-wrap items-center gap-6 rounded-[8px] px-4 py-3 text-[0.85rem]">
                      <div>
                        <span className="text-[var(--muted)]">Total analisado: </span>
                        <strong className="font-pangolin-mono text-[var(--text)]">
                          {auditSummary.totalItems}
                        </strong>
                      </div>
                      <div>
                        <span className="text-[var(--muted)]">Senhas fracas (&lt; 50 bits): </span>
                        <strong
                          className="font-pangolin-mono"
                          style={{ color: auditSummary.weakCount > 0 ? 'var(--danger)' : 'var(--success)' }}
                        >
                          {auditSummary.weakCount}
                        </strong>
                      </div>
                      <div>
                        <span className="text-[var(--muted)]">Senhas reutilizadas: </span>
                        <strong
                          className="font-pangolin-mono"
                          style={{ color: auditSummary.reusedCount > 0 ? 'var(--warning)' : 'var(--success)' }}
                        >
                          {auditSummary.reusedCount}
                        </strong>
                      </div>
                      <div>
                        <span className="text-[var(--muted)]">Sem TOTP (2FA): </span>
                        <strong className="font-pangolin-mono text-[var(--text)]">
                          {auditSummary.missingTotpCount}
                        </strong>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                      {auditSummary.findings.map((finding) => {
                        const targetItem = items.find((i) => i.id === finding.itemId);
                        return (
                          <div
                            key={finding.itemId}
                            className="pangolin-glass-row flex items-center justify-between gap-3 rounded-[8px] px-3 py-2.5"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2">
                                {(finding.isWeak || finding.isReused) && (
                                  <ShieldAlert
                                    size={14}
                                    style={{ color: finding.isWeak ? 'var(--danger)' : 'var(--warning)' }}
                                  />
                                )}
                                <span className="truncate text-[0.9rem] font-semibold text-[var(--text)]">
                                  {finding.title}
                                </span>
                              </div>
                              <p className="mt-0.5 text-[0.75rem] text-[var(--muted)]">
                                {finding.isWeak ? 'Senha fraca' : 'Entropia adequada'}
                                <span aria-hidden="true"> · </span>
                                {finding.isReused ? 'Senha reutilizada' : 'Senha única'}
                                <span aria-hidden="true"> · </span>
                                {finding.missingTotp ? 'Sem TOTP' : 'TOTP ativo'}
                              </p>
                              <div className="mt-1.5">
                                <EntropyMeter bits={finding.bits} />
                              </div>
                            </div>
                            {targetItem && (finding.isWeak || finding.isReused || finding.missingTotp) && (
                              <button
                                type="button"
                                onClick={() => handleLoadForEdit(targetItem)}
                                className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                              >
                                Corrigir
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>

                    <pre className="font-pangolin-mono pangolin-glass-well overflow-x-auto rounded-[8px] p-3 text-[0.8rem] text-[var(--muted)]">
                      <code>
                        {JSON.stringify(
                          {
                            auditTimestamp: new Date().toISOString(),
                            totalItems: auditSummary.totalItems,
                            weakItems: auditSummary.weakCount,
                            reusedPasswords: auditSummary.reusedCount,
                            missingTotp: auditSummary.missingTotpCount,
                          },
                          null,
                          2
                        )}
                      </code>
                    </pre>
                  </div>
                )}

                {panelMode === 'export' && (
                  <div className="flex flex-col gap-3">
                    <p className="text-[0.85rem] text-[var(--muted)]">
                      O payload abaixo é selado localmente antes de qualquer exportação. A chave
                      mestre nunca sai do dispositivo.
                    </p>
                    <pre className="font-pangolin-mono pangolin-glass-well max-h-[260px] overflow-auto rounded-[8px] p-3 text-[0.8rem] leading-relaxed text-[var(--text)]">
                      <code>{encryptedPayload}</code>
                    </pre>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleCopyPanelText(encryptedPayload)}
                        className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        style={
                          panelCopied
                            ? { color: 'var(--success)', borderColor: 'var(--success)' }
                            : undefined
                        }
                      >
                        {panelCopied ? <Check size={14} /> : <Copy size={14} />}
                        {panelCopied ? 'JSON Copiado' : 'Copiar JSON'}
                      </button>
                      <button
                        type="button"
                        onClick={handleDownloadBackup}
                        className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                      >
                        <Download size={14} />
                        Baixar .json
                      </button>
                    </div>
                  </div>
                )}
              </section>
            )}
          </main>
        </div>
      )}
    </div>
  );
}

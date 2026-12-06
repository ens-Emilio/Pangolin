import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Keyboard,
  Lock,
  Moon,
  Palette,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Star,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import {
  auditVaultItems,
  calculateEntropyBits,
  checkHibpKAnonymity,
  domainSupports2fa,
  fuzzyMatch,
  generatePassword,
  type GeneratorOptions,
  type VaultItem,
} from './utils/pangolin';
import {
  addLoginItem,
  changeMasterPassword,
  computeTotpCode,
  deleteVaultItem,
  emptyVaultTrash,
  exportCsvVault,
  exportEncryptedVaultJson,
  generatePassphraseCmd,
  generateStrongPassword,
  getVaultStatus,
  importCsvVault,
  listVaultItems,
  listVaultTrash,
  lockVaultBackend,
  migrateLegacyVaultStorage,
  resetVaultBackend,
  restoreVaultItem,
  type TrashItem,
  toggleContentProtection,
  unlockOrCreateVault,
  unlockWithRecoveryKey,
  updateLoginItem,
} from './utils/tauriBridge';
import { LOCALE_LABELS, TRANSLATIONS, type Locale } from './i18n/translations';
import { EntropyMeter } from './components/EntropyMeter';
import { PangolinLogo } from './components/PangolinLogo';
import {
  applyTravelMode,
  filterByAdvancedQuery,
  generateEmergencyKitHtml,
} from './utils/vaultPro';
import { checkForAppUpdate, type AvailableUpdate } from './utils/updater';
import pkg from '../package.json';

const APP_VERSION = `v${pkg.version}`;
const AUTO_LOCK_MS = 5 * 60 * 1000;

type PanelMode = 'none' | 'generator' | 'audit' | 'export' | 'themes';
type BuiltinTheme = 'black' | 'white' | 'high-contrast' | 'system';

export function App() {
  const [locale, setLocale] = useState<Locale>(() => {
    const saved = typeof window !== 'undefined' ? localStorage.getItem('pangolin-locale') : null;
    return saved === 'en' ||
      saved === 'es' ||
      saved === 'fr' ||
      saved === 'de' ||
      saved === 'ja' ||
      saved === 'zh'
      ? saved
      : 'pt-BR';
  });
  const t = TRANSLATIONS[locale];

  const [theme, setTheme] = useState<BuiltinTheme>(() => {
    const saved = typeof window !== 'undefined' ? localStorage.getItem('pangolin-theme') : null;
    return saved === 'white' || saved === 'high-contrast' || saved === 'system' ? saved : 'black';
  });
  const [fontSizePx, setFontSizePx] = useState<number>(() => {
    const saved = typeof window !== 'undefined' ? Number(localStorage.getItem('pangolin-font-size')) : 16;
    return saved >= 14 && saved <= 20 ? saved : 16;
  });
  const [compactMode, setCompactMode] = useState(false);
  const [showVirtualKeyboard, setShowVirtualKeyboard] = useState(false);
  const [statusFilter, setStatusFilter] = useState<'all' | 'weak' | 'no-totp'>('all');
  const [undoDeleted, setUndoDeleted] = useState<TrashItem | null>(null);
  const [autoDestructEnabled, setAutoDestructEnabled] = useState<boolean>(
    () => typeof window !== 'undefined' && localStorage.getItem('pangolin-autodestruct') === '1'
  );
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [securityLogs, setSecurityLogs] = useState<Array<{ ts: string; event: string }>>(() => {
    try {
      return JSON.parse(localStorage.getItem('pangolin-sec-logs') || '[]');
    } catch {
      return [];
    }
  });
  const [hibpResults, setHibpResults] = useState<Record<string, number>>({});
  const [hibpChecking, setHibpChecking] = useState(false);
  const [keyfileHash, setKeyfileHash] = useState<string>('');
  const [keyfileName, setKeyfileName] = useState<string>('');
  const [quickPinHash, setQuickPinHash] = useState<string>(
    () => (typeof window !== 'undefined' ? localStorage.getItem('pangolin-pin-hash') || '' : '')
  );
  const [pinInput, setPinInput] = useState('');
  const [newPinInput, setNewPinInput] = useState('');
  const [pinAttempts, setPinAttempts] = useState(0);
  const [folderFilter, setFolderFilter] = useState<string>('all');
  const [itemFolder, setItemFolder] = useState<string>('');
  const [foldersMap, setFoldersMap] = useState<Record<string, string>>(() => {
    try {
      return JSON.parse(localStorage.getItem('pangolin-folders') || '{}');
    } catch {
      return {};
    }
  });
  const [itemKind, setItemKind] = useState<string>('login');
  const [kindFilter, setKindFilter] = useState<string>('all');
  const [kindsMap, setKindsMap] = useState<Record<string, string>>(() => {
    try {
      return JSON.parse(localStorage.getItem('pangolin-kinds') || '{}');
    } catch {
      return {};
    }
  });
  const [trashItems, setTrashItems] = useState<TrashItem[]>([]);
  const [showTrash, setShowTrash] = useState(false);
  const [duressHash, setDuressHash] = useState<string>(
    () => (typeof window !== 'undefined' ? localStorage.getItem('pangolin-duress-hash') || '' : '')
  );
  const [newDuressInput, setNewDuressInput] = useState('');
  const [lockOnHide, setLockOnHide] = useState<boolean>(
    () => typeof window !== 'undefined' && localStorage.getItem('pangolin-lock-hide') === '1'
  );
  const [sendSecretInput, setSendSecretInput] = useState('');
  const [sendGeneratedLink, setSendGeneratedLink] = useState('');
  const [vaultProfile, setVaultProfile] = useState<string>(
    () => (typeof window !== 'undefined' ? localStorage.getItem('pangolin-profile') || 'Pessoal' : 'Pessoal')
  );
  const [lockShortcutKey, setLockShortcutKey] = useState<string>(
    () => (typeof window !== 'undefined' ? localStorage.getItem('pangolin-lock-key') || 'l' : 'l')
  );
  const [argonMemMiB, setArgonMemMiB] = useState<number>(64);
  const [argonIters, setArgonIters] = useState<number>(3);
  const [argonThreads, setArgonThreads] = useState<number>(4);
  const [customFieldsInput, setCustomFieldsInput] = useState('');
  const [threeColLayout, setThreeColLayout] = useState(false);
  const [siteRuleDomain, setSiteRuleDomain] = useState('');
  const [siteRules, setSiteRules] = useState<Record<string, { length: number; symbols: boolean }>>(() => {
    try {
      return JSON.parse(localStorage.getItem('pangolin-site-rules') || '{}');
    } catch {
      return {};
    }
  });

  const appendSecLog = (event: string) => {
    setSecurityLogs((prev) => {
      const next = [{ ts: new Date().toISOString().slice(0, 19).replace('T', ' '), event }, ...prev].slice(0, 30);
      localStorage.setItem('pangolin-sec-logs', JSON.stringify(next));
      return next;
    });
  };
  const [contentProtected, setContentProtected] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [commandQuery, setCommandQuery] = useState('');
  const [csvImportMsg, setCsvImportMsg] = useState<string | null>(null);
  const [genHistory, setGenHistory] = useState<string[]>([]);
  const [onlyFavorites, setOnlyFavorites] = useState(false);
  const [favoriteIds, setFavoriteIds] = useState<Record<string, boolean>>(() => {
    try {
      return JSON.parse(localStorage.getItem('pangolin-favorites') || '{}');
    } catch {
      return {};
    }
  });
  const [customTheme, setCustomTheme] = useState({
    bg: '#000000',
    surface: '#0e0e0e',
    text: '#ffffff',
    primary: '#ffffff',
  });

  const [vaultInitialized, setVaultInitialized] = useState<boolean>(true);
  const [isUnlocked, setIsUnlocked] = useState(false);
  const [items, setItems] = useState<VaultItem[]>([]);
  const [masterPw, setMasterPw] = useState('');
  const [confirmMasterPw, setConfirmMasterPw] = useState('');
  const [showMasterPw, setShowMasterPw] = useState(false);
  const [authInvalid, setAuthInvalid] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [recoveryMode, setRecoveryMode] = useState(false);
  const [recoveryInput, setRecoveryInput] = useState('');
  const [newRecoveryPw, setNewRecoveryPw] = useState('');
  const [newVaultRecoveryKey, setNewVaultRecoveryKey] = useState<string | null>(null);
  const [confirmResetVault, setConfirmResetVault] = useState(false);
  const [currentPwInput, setCurrentPwInput] = useState('');
  const [nextPwInput, setNextPwInput] = useState('');
  const [changePwFeedback, setChangePwFeedback] = useState<{ ok: boolean; msg: string } | null>(null);
  const [authStatus, setAuthStatus] = useState<{
    tone: 'warning' | 'danger' | 'success';
    message: string;
  }>({
    tone: 'warning',
    message: TRANSLATIONS['pt-BR'].vaultLockedDefault,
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
  const [lastActivityAt, setLastActivityAt] = useState<number>(() => Date.now());
  const [availableUpdate, setAvailableUpdate] = useState<AvailableUpdate | null>(null);
  const [updateProgress, setUpdateProgress] = useState<number | null>(null);
  const [themesOpen, setThemesOpen] = useState(false);
  const [localeMenuOpen, setLocaleMenuOpen] = useState(false);
  const [sortBy, setSortBy] = useState<'recent' | 'az'>('recent');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [totpCache, setTotpCache] = useState<Record<string, { code: string; remainingSec: number } | null>>({});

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

  useEffect(() => {
    getVaultStatus()
      .then((status) => {
        setVaultInitialized(status.initialized || Boolean(status.storage_error));
        if (status.storage_error) {
          setAuthStatus({ tone: 'danger', message: status.storage_error });
        } else if (!status.initialized) {
          setAuthStatus({ tone: 'warning', message: t.createVaultDesc });
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    const resolved =
      theme === 'system'
        ? window.matchMedia('(prefers-color-scheme: light)').matches
          ? 'white'
          : 'black'
        : theme;
    document.documentElement.dataset.theme = resolved;
    localStorage.setItem('pangolin-theme', theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.style.fontSize = `${fontSizePx}px`;
    localStorage.setItem('pangolin-font-size', String(fontSizePx));
  }, [fontSizePx]);

  useEffect(() => {
    document.documentElement.lang = locale;
    localStorage.setItem('pangolin-locale', locale);
  }, [locale]);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, [panelMode]);

  useEffect(() => {
    void checkForAppUpdate().then((upd) => {
      if (upd) setAvailableUpdate(upd);
    });
  }, []);

  useEffect(() => {
    if (panelMode === 'export' && isUnlocked) {
      exportEncryptedVaultJson()
        .then(setEncryptedPayload)
        .catch(() => {});
    }
  }, [panelMode, items, isUnlocked]);

  useEffect(() => {
    const interval = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!isUnlocked) return;
    const withTotp = items.filter((i) => i.totpSecret);
    if (withTotp.length === 0) return;
    let cancelled = false;
    Promise.all(
      withTotp.map(async (item) => {
        const result = await computeTotpCode(item.totpSecret!, nowMs).catch(() => null);
        return [item.id, result] as const;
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
    setTrashItems([]);
    setUndoDeleted(null);
    setCustomFieldsInput('');
    setItemTotp('');
    setTotpCache({});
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
      message: reason ?? t.vaultLockedManual,
    });
    window.setTimeout(() => masterPwInputRef.current?.focus(), 40);
  };

  useEffect(() => {
    if (!isUnlocked) return;
    setLastActivityAt(Date.now());
    let timer = window.setTimeout(() => {
      void lockVault(t.vaultLockedAuto);
    }, AUTO_LOCK_MS);

    const resetTimer = () => {
      setLastActivityAt(Date.now());
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        void lockVault(t.vaultLockedAuto);
      }, AUTO_LOCK_MS);
    };

    const events = ['mousemove', 'keydown', 'mousedown', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    const onVisChange = () => {
      if (lockOnHide && document.hidden) {
        void lockVault(t.vaultLockedAuto);
      }
    };
    document.addEventListener('visibilitychange', onVisChange);
    return () => {
      window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
      document.removeEventListener('visibilitychange', onVisChange);
    };
  }, [isUnlocked, t.vaultLockedAuto, lockOnHide]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const isMod = e.ctrlKey || e.metaKey;
      if (isUnlocked && isMod && e.shiftKey && e.key.toLowerCase() === 'p') {
        e.preventDefault();
        setCommandPaletteOpen((o) => !o);
        setCommandQuery('');
      } else if (isUnlocked && isMod && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (isUnlocked && isMod && e.key.toLowerCase() === lockShortcutKey.toLowerCase()) {
        e.preventDefault();
        void lockVault();
      } else if (isUnlocked && e.key === 'Escape') {
        if (commandPaletteOpen) {
          e.preventDefault();
          setCommandPaletteOpen(false);
        } else if (panelMode !== 'none') {
          e.preventDefault();
          setPanelMode('none');
        }
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isUnlocked, panelMode, commandPaletteOpen]);

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (recoveryMode) {
      if (!recoveryInput.trim() || newRecoveryPw.trim().length < 4) {
        setAuthInvalid(true);
        setAuthStatus({ tone: 'danger', message: t.recoveryInvalid });
        return;
      }
      setAuthBusy(true);
      setAuthInvalid(false);
      setAuthStatus({ tone: 'warning', message: t.derivingKey });
      try {
        await unlockWithRecoveryKey(recoveryInput.trim(), newRecoveryPw);
        await migrateLegacyVaultStorage();
        const [loaded, trash] = await Promise.all([listVaultItems(), listVaultTrash()]);
        setItems(loaded);
        setTrashItems(trash);
        setIsUnlocked(true);
        setRecoveryMode(false);
        setRecoveryInput('');
        setNewRecoveryPw('');
        setAuthStatus({ tone: 'success', message: t.recoverySuccess });
      } catch (error) {
        await lockVaultBackend().catch(() => {});
        setAuthInvalid(true);
        setAuthStatus({ tone: 'danger', message: String(error) });
      } finally {
        setAuthBusy(false);
      }
      return;
    }

    if (masterPw.trim().length < 4) {
      setAuthInvalid(true);
      setAuthStatus({ tone: 'danger', message: t.invalidMasterPwLength });
      return;
    }

    if (!vaultInitialized && masterPw !== confirmMasterPw) {
      setAuthInvalid(true);
      setAuthStatus({ tone: 'danger', message: t.passwordMismatch });
      return;
    }

    setAuthBusy(true);
    setAuthInvalid(false);
    setAuthStatus({ tone: 'warning', message: t.derivingKey });

    let backendUnlocked = false;
    try {
      // Feature #6: Check Duress Password first — opens empty decoy vault
      if (duressHash && vaultInitialized) {
        const dBuf = await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(`pangolin-duress:${masterPw}`)
        );
        const dHex = Array.from(new Uint8Array(dBuf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        if (dHex === duressHash) {
          setItems([]);
          setIsUnlocked(true);
          setMasterPw('');
          setAuthBusy(false);
          return;
        }
      }
      const effectivePw = keyfileHash ? `${masterPw}::kf:${keyfileHash}` : masterPw;
      const result = await unlockOrCreateVault(effectivePw);
      backendUnlocked = true;
      if (result.created && result.recoveryKey) {
        setNewVaultRecoveryKey(result.recoveryKey);
        setVaultInitialized(true);
      }
      await migrateLegacyVaultStorage();
      const [loaded, trash] = await Promise.all([listVaultItems(), listVaultTrash()]);
      setItems(loaded);
      setTrashItems(trash);
      setAuthStatus({ tone: 'success', message: t.vaultUnlocked });
      setIsUnlocked(true);
      setFailedAttempts(0);
      appendSecLog('unlock_success');
      setMasterPw('');
      setConfirmMasterPw('');
    } catch (error) {
      if (backendUnlocked || String(error) !== 'INVALID_MASTER_PASSWORD') {
        await lockVaultBackend().catch(() => {});
        setAuthInvalid(true);
        setAuthStatus({ tone: 'danger', message: String(error) });
        return;
      }
      const nextFails = failedAttempts + 1;
      setFailedAttempts(nextFails);
      appendSecLog(`unlock_failed (#${nextFails})`);
      if (autoDestructEnabled && nextFails >= 5) {
        await handleResetVault();
        appendSecLog('auto_destruct_triggered');
      } else {
        setAuthInvalid(true);
        setAuthStatus({ tone: 'danger', message: t.wrongMasterPw });
      }
    } finally {
      setAuthBusy(false);
    }
  };

  const handleChangeMasterPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (currentPwInput.trim().length < 4 || nextPwInput.trim().length < 4) {
      setChangePwFeedback({ ok: false, msg: t.changeMasterPwError });
      return;
    }
    try {
      await changeMasterPassword(currentPwInput, nextPwInput);
      setCurrentPwInput('');
      setNextPwInput('');
      setChangePwFeedback({ ok: true, msg: t.changeMasterPwSuccess });
      window.setTimeout(() => setChangePwFeedback(null), 3500);
    } catch {
      setChangePwFeedback({ ok: false, msg: t.changeMasterPwError });
    }
  };

  const handleResetVault = async () => {
    try {
      await resetVaultBackend();
    } catch (error) {
      setAuthStatus({ tone: 'danger', message: String(error) });
      return;
    }
    setVaultInitialized(false);
    setIsUnlocked(false);
    setItems([]);
    setTrashItems([]);
    setUndoDeleted(null);
    setCustomFieldsInput('');
    setItemTotp('');
    setTotpCache({});
    setMasterPw('');
    setConfirmMasterPw('');
    setRecoveryMode(false);
    setConfirmResetVault(false);
    setNewVaultRecoveryKey(null);
    setPanelMode('none');
    setAuthInvalid(false);
    setAuthStatus({ tone: 'warning', message: t.resetVaultDone });
  };

  const [travelMode] = useState(false);
  const filteredItems = useMemo(() => {
    const q = searchQuery.trim();
    const visible = applyTravelMode(items, travelMode);
    const preFiltered = visible.filter((item) => {
      if (onlyFavorites && !favoriteIds[item.id]) return false;
      if (folderFilter !== 'all' && (foldersMap[item.id] || '') !== folderFilter) return false;
      if (kindFilter !== 'all' && (kindsMap[item.id] || 'login') !== kindFilter) return false;
      if (statusFilter === 'weak' && calculateEntropyBits(item.password) >= 50) return false;
      if (statusFilter === 'no-totp' && !!item.totpSecret) return false;
      return true;
    });
    const list = q ? filterByAdvancedQuery(preFiltered, q) : preFiltered;
    return [...list].sort((a, b) => {
      const favDiff = Number(!!favoriteIds[b.id]) - Number(!!favoriteIds[a.id]);
      if (favDiff !== 0) return favDiff;
      if (sortBy === 'az') {
        return a.title.localeCompare(b.title, undefined, { sensitivity: 'base' });
      }
      return 0;
    });
  }, [items, searchQuery, onlyFavorites, favoriteIds, statusFilter, folderFilter, foldersMap, kindFilter, kindsMap, sortBy]);

  const availableFolders = useMemo(
    () => Array.from(new Set(Object.values(foldersMap).filter(Boolean))).sort(),
    [foldersMap]
  );

  const availableTags = useMemo(
    () =>
      Array.from(
        new Set(
          items
            .flatMap((it) => it.tags ?? [])
            .map((tag) => tag.trim())
            .filter(Boolean)
        )
      ).sort(),
    [items]
  );

  const toggleFavorite = (id: string) => {
    setFavoriteIds((prev) => {
      const next = { ...prev, [id]: !prev[id] };
      localStorage.setItem('pangolin-favorites', JSON.stringify(next));
      return next;
    });
  };

  const auditSummary = useMemo(() => auditVaultItems(items), [items]);

  const handleCopyPassword = async (id: string, password: string) => {
    try {
      await navigator.clipboard?.writeText(password);
    } catch {
      // ignore
    }
    setCopiedTimer({ id, seconds: 20 });
  };

  const handleCopyPanelText = async (text: string) => {
    try {
      await navigator.clipboard?.writeText(text);
    } catch {
      // ignore
    }
    setPanelCopied(true);
    window.setTimeout(() => setPanelCopied(false), 2000);
  };

  const handleClearClipboardNow = async () => {
    try {
      await navigator.clipboard?.writeText('');
    } catch {
      // ignore
    }
    setCopiedTimer(null);
  };

  const handleDownloadEmergencyKit = (recoveryKey?: string) => {
    const html = generateEmergencyKitHtml(
      vaultProfile || 'local-vault',
      recoveryKey || 'Use sua Chave de Recuperação 256-bit gerada na criação do cofre',
      localStorage.getItem('pangolin-sync-url') || ''
    );
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'pangolin-emergency-kit.html';
    a.click();
    URL.revokeObjectURL(url);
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
    setGenHistory((prev) => [pw, ...prev.filter((p) => p !== pw)].slice(0, 10));
  };

  const generateDiceware = async () => {
    const phrase = await generatePassphraseCmd();
    setGeneratedPw(phrase);
    setGenHistory((prev) => [phrase, ...prev.filter((p) => p !== phrase)].slice(0, 10));
  };

  const applyCustomThemeVars = (ct = customTheme) => {
    const root = document.documentElement;
    root.style.setProperty('--bg', ct.bg);
    root.style.setProperty('--surface', ct.surface);
    root.style.setProperty('--surface-solid', ct.surface);
    root.style.setProperty('--text', ct.text);
    root.style.setProperty('--primary', ct.primary);
  };

  const clearCustomThemeVars = () => {
    const root = document.documentElement;
    ['--bg', '--surface', '--surface-solid', '--text', '--primary'].forEach((k) =>
      root.style.removeProperty(k)
    );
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
      setFormFeedback(t.requiredFieldsError);
      return;
    }

    const parsedTags = itemTags
      .split(',')
      .map((tag) => tag.trim())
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
          customFields: customFieldsInput.trim() || undefined,
          tags: parsedTags,
        });
        setItems((prev) => prev.map((it) => (it.id === editingId ? updated : it)));
        setFormFeedback(t.credentialUpdated);
      } else {
        const created = await addLoginItem({
          title: itemTitle.trim(),
          username: itemUser.trim(),
          domain: itemDomain.trim(),
          password: itemPass,
          totpSecret: itemTotp.trim() || undefined,
          customFields: customFieldsInput.trim() || undefined,
          tags: parsedTags,
        });
        setItems((prev) => [created, ...prev]);
        setKindsMap((prev) => {
          const next = { ...prev, [created.id]: itemKind };
          localStorage.setItem('pangolin-kinds', JSON.stringify(next));
          return next;
        });
        if (itemFolder.trim()) {
          setFoldersMap((prev) => {
            const next = { ...prev, [created.id]: itemFolder.trim() };
            localStorage.setItem('pangolin-folders', JSON.stringify(next));
            return next;
          });
        }
        setFormFeedback(t.credentialSaved);
      }

      setEditingId(null);
      setItemTitle('');
      setItemUser('');
      setItemDomain('');
      setItemPass('');
      setItemTotp('');
      setItemTags('');
      setCustomFieldsInput('');
      setShowFormPass(false);
      setFormErrors({});
      window.setTimeout(() => setFormFeedback(null), 3000);
    } catch (err) {
      setFormFeedback(String(err));
    }
  };

  const handleDeleteItem = async (id: string) => {
    try {
      const deleted = await deleteVaultItem(id);
      setItems((prev) => prev.filter((item) => item.id !== id));
      if (editingId === id) {
        handleResetForm();
      }
      setConfirmDeleteId(null);
      setTrashItems((prev) => [deleted, ...prev.filter((item) => item.id !== id)]);
      setUndoDeleted(deleted);
      window.setTimeout(() => setUndoDeleted((cur) => (cur?.id === id ? null : cur)), 6000);
    } catch (error) {
      setFormFeedback(String(error));
    }
  };

  const handleRestoreItem = async (id: string) => {
    try {
      const restored = await restoreVaultItem(id);
      setItems((prev) => [restored, ...prev.filter((item) => item.id !== id)]);
      setTrashItems((prev) => prev.filter((item) => item.id !== id));
      setUndoDeleted((item) => item?.id === id ? null : item);
    } catch (error) {
      setFormFeedback(String(error));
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
    setCustomFieldsInput(item.customFields ?? '');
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
    setCustomFieldsInput('');
    setFormErrors({});
    setFormFeedback(null);
  };

  const cycleLocale = () => {
    const order: Locale[] = ['pt-BR', 'en', 'es', 'fr', 'de', 'ja', 'zh'];
    const next = order[(order.indexOf(locale) + 1) % order.length];
    setLocale(next);
  };

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      {!isUnlocked ? (
        <div className="flex min-h-screen flex-col items-center justify-center px-4 py-16">
          <div className="mb-4 flex items-center gap-2">
            <button
              type="button"
              onClick={() => setTheme(theme === 'black' ? 'white' : 'black')}
              className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
            >
              {theme === 'black' ? <Sun size={14} /> : <Moon size={14} />}
              {theme === 'black' ? t.modeWhite : t.modeBlack}
            </button>
            <button
              type="button"
              onClick={cycleLocale}
              className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
              aria-label="Switch language"
            >
              <Globe size={14} />
              {LOCALE_LABELS[locale]}
            </button>
            <button
              type="button"
              onClick={() => setShowVirtualKeyboard((v) => !v)}
              className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
              aria-label="Virtual Keyboard"
            >
              <Keyboard size={14} />
              Teclado Virtual
            </button>
            <select
              value={vaultProfile}
              onChange={(e) => {
                setVaultProfile(e.target.value);
                localStorage.setItem('pangolin-profile', e.target.value);
              }}
              className="pangolin-input py-1 px-2 text-[0.78rem]"
              aria-label="Vault profile"
            >
              <option value="Pessoal">Perfil: Pessoal</option>
              <option value="Trabalho">Perfil: Trabalho</option>
              <option value="Cliente">Perfil: Cliente</option>
            </select>
          </div>

          {showVirtualKeyboard && (
            <div className="pangolin-glass-card mb-4 flex max-w-[420px] flex-wrap justify-center gap-1 rounded-[10px] p-2.5">
              {'1234567890qwertyuiopasdfghjklzxcvbnm!@#$%*'.split('').map((ch) => (
                <button
                  key={ch}
                  type="button"
                  onClick={() => setMasterPw((prev) => prev + ch)}
                  className="pangolin-btn pangolin-btn-secondary px-2 py-1 text-[0.78rem] font-pangolin-mono"
                >
                  {ch}
                </button>
              ))}
              <button
                type="button"
                onClick={() => setMasterPw((prev) => prev.slice(0, -1))}
                className="pangolin-btn pangolin-btn-danger px-2.5 py-1 text-[0.78rem]"
              >
                ⌫
              </button>
            </div>
          )}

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
                    {!vaultInitialized ? t.createVaultHeading : 'Pangolin Vault'}
                  </h1>
                  <p className="text-[0.85rem] leading-[1.45] text-[var(--muted)]">{t.subtitle}</p>
                </div>
              </div>
              <span className="font-pangolin-mono text-[0.72rem] text-[var(--muted)]">
                {APP_VERSION}
              </span>
            </div>

            {!recoveryMode ? (
              <div className="flex flex-col gap-1.5 pt-1">
                <label htmlFor="masterPw" className="text-[0.85rem] font-medium text-[var(--text)]">
                  {t.masterPassword}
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
                    placeholder={t.masterPasswordPlaceholder}
                    aria-invalid={authInvalid ? 'true' : 'false'}
                    className={`pangolin-input w-full pr-10 ${showMasterPw ? 'font-pangolin-mono' : ''}`}
                    autoFocus
                    disabled={authBusy}
                  />
                  <button
                    type="button"
                    onClick={() => setShowMasterPw((v) => !v)}
                    className="absolute right-2 z-10 rounded p-1.5 text-[var(--muted)] transition-colors hover:text-[var(--text)]"
                  >
                    {showMasterPw ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
                {!vaultInitialized && (
                  <>
                    {masterPw && (
                      <div className="pt-1">
                        <EntropyMeter bits={calculateEntropyBits(masterPw)} />
                      </div>
                    )}
                    <label htmlFor="confirmMasterPw" className="pt-1 text-[0.85rem] font-medium text-[var(--text)]">
                      {t.confirmMasterPassword}
                    </label>
                    <input
                      id="confirmMasterPw"
                      type={showMasterPw ? 'text' : 'password'}
                      value={confirmMasterPw}
                      onChange={(e) => {
                        setConfirmMasterPw(e.target.value);
                        if (authInvalid) setAuthInvalid(false);
                      }}
                      placeholder={t.confirmMasterPasswordPlaceholder}
                      aria-invalid={authInvalid ? 'true' : 'false'}
                      className={`pangolin-input w-full ${showMasterPw ? 'font-pangolin-mono' : ''}`}
                      disabled={authBusy}
                    />
                  </>
                )}
                <div className="flex items-center justify-between pt-1 text-[0.78rem] text-[var(--muted)]">
                  <label className="cursor-pointer hover:text-[var(--text)] hover:underline">
                    {keyfileName ? `Keyfile: ${keyfileName}` : '+ Anexar Keyfile local (opcional)'}
                    <input
                      type="file"
                      className="hidden"
                      onChange={async (e) => {
                        const file = e.target.files?.[0];
                        if (!file) return;
                        const buf = await file.arrayBuffer();
                        const digest = await crypto.subtle.digest('SHA-256', buf);
                        const hex = Array.from(new Uint8Array(digest))
                          .map((b) => b.toString(16).padStart(2, '0'))
                          .join('');
                        setKeyfileHash(hex);
                        setKeyfileName(file.name);
                      }}
                    />
                  </label>
                  {keyfileName && (
                    <button
                      type="button"
                      onClick={() => {
                        setKeyfileHash('');
                        setKeyfileName('');
                      }}
                      className="text-[var(--danger)] hover:underline"
                    >
                      Remover
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div className="flex flex-col gap-2 pt-1">
                <div className="flex flex-col gap-1">
                  <label htmlFor="recoveryInput" className="text-[0.85rem] font-medium text-[var(--text)]">
                    {t.recoveryKeyLabel}
                  </label>
                  <input
                    id="recoveryInput"
                    type="text"
                    value={recoveryInput}
                    onChange={(e) => setRecoveryInput(e.target.value)}
                    placeholder={t.recoveryKeyPlaceholder}
                    className="pangolin-input font-pangolin-mono text-[0.85rem]"
                    disabled={authBusy}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="newRecoveryPw" className="text-[0.85rem] font-medium text-[var(--text)]">
                    {t.newMasterPwLabel}
                  </label>
                  <input
                    id="newRecoveryPw"
                    type="password"
                    value={newRecoveryPw}
                    onChange={(e) => setNewRecoveryPw(e.target.value)}
                    placeholder={t.masterPasswordPlaceholder}
                    className="pangolin-input"
                    disabled={authBusy}
                  />
                </div>
              </div>
            )}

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
                {authBusy
                  ? t.unlocking
                  : !vaultInitialized
                    ? t.createVault
                    : recoveryMode
                      ? t.recoverVaultBtn
                      : t.unlock}
              </button>
            </div>

            {!vaultInitialized && (
              <p className="text-[0.78rem] leading-[1.45] text-[var(--muted)]">
                Como o Pangolin não guarda sua senha mestra, não existe botão &ldquo;Esqueci minha senha&rdquo;. Guarde sua Chave de Recuperação em um local físico seguro.
              </p>
            )}

            <details className="rounded-[8px] border border-[var(--border-subtle)] px-3 py-2 text-[0.76rem] text-[var(--muted)]">
              <summary className="cursor-pointer select-none font-medium text-[var(--text)]">
                Ver detalhes criptográficos
              </summary>
              <p className="mt-1.5 leading-[1.45]">
                Suas senhas são cifradas localmente com XChaCha20-Poly1305 (AEAD) e derivação Argon2id + HKDF-SHA256 antes de qualquer exportação ou sincronização.
              </p>
            </details>

            {vaultInitialized && (
              <div className="flex flex-col items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    setRecoveryMode((m) => !m);
                    setAuthInvalid(false);
                  }}
                  className="text-center text-[0.78rem] text-[var(--muted)] hover:text-[var(--text)] hover:underline"
                >
                  {recoveryMode ? t.backToUnlock : t.recoverWithKey}
                </button>
                {!confirmResetVault ? (
                  <button
                    type="button"
                    onClick={() => setConfirmResetVault(true)}
                    className="text-center text-[0.75rem] text-[var(--danger)] hover:underline"
                  >
                    {t.resetVaultBtn}
                  </button>
                ) : (
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => void handleResetVault()}
                      className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                    >
                      {t.resetVaultConfirmBtn}
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmResetVault(false)}
                      className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                    >
                      {t.cancel}
                    </button>
                  </div>
                )}
              </div>
            )}

            <p className="text-center text-[0.75rem] text-[var(--muted)]">{t.authFooter}</p>
          </form>
        </div>
      ) : (
        <div className="flex min-h-screen flex-col">
          <header className="pangolin-glass-bar sticky top-0 z-30 flex min-h-[56px] flex-wrap items-center justify-between gap-3 border-b px-5 py-2">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => {
                  setPanelMode('none');
                  setThemesOpen(false);
                  setLocaleMenuOpen(false);
                }}
                className="flex items-center gap-2.5 rounded-[8px] px-1 py-0.5 text-left transition-opacity hover:opacity-85"
                title="Voltar ao Cofre"
              >
                <PangolinLogo size={26} className="text-[var(--text)]" />
                <span className="brand text-[1.1rem] font-bold leading-[1.3] tracking-[0.01em] text-[var(--text)]">
                  Pangolin
                </span>
                <span className="font-pangolin-mono text-[0.7rem] text-[var(--muted)]">
                  {APP_VERSION}
                </span>
              </button>
              <span aria-hidden="true" className="text-[var(--border)]">
                |
              </span>
              <span className="inline-flex items-center gap-1.5 text-[0.75rem] font-medium text-[var(--success)]">
                <ShieldCheck size={14} />
                {t.synced}
              </span>
            </div>

            <div className="flex flex-1 flex-wrap items-center justify-end gap-2.5">
              <div className="relative min-w-[220px] flex-1 sm:max-w-[280px] sm:flex-initial">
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
                  placeholder={t.searchPlaceholder}
                  className="pangolin-input w-full py-[7px] pl-9 pr-8 text-[0.85rem]"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => {
                      setSearchQuery('');
                      searchInputRef.current?.focus();
                    }}
                    className="absolute right-2 top-1/2 z-10 -translate-y-1/2 rounded p-1 text-[var(--muted)] hover:bg-[var(--secondary-hover)] hover:text-[var(--text)]"
                  >
                    <X size={13} />
                  </button>
                )}
              </div>

              <div className="actions flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setPanelMode('none');
                    setThemesOpen(false);
                    setLocaleMenuOpen(false);
                  }}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'none' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  Cofre
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPanelMode((m) => (m === 'audit' ? 'none' : 'audit'));
                    setThemesOpen(false);
                    setLocaleMenuOpen(false);
                  }}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'audit' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  {t.audit}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPanelMode((m) => (m === 'generator' ? 'none' : 'generator'));
                    setThemesOpen(false);
                    setLocaleMenuOpen(false);
                  }}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'generator' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  {t.generator}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPanelMode((m) => (m === 'export' ? 'none' : 'export'));
                    setThemesOpen(false);
                    setLocaleMenuOpen(false);
                  }}
                  className={`pangolin-btn pangolin-btn-sm ${
                    panelMode === 'export' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  {t.export}
                </button>
                <div className="relative">
                  <button
                    type="button"
                    onClick={() => {
                      setThemesOpen((o) => !o);
                      setLocaleMenuOpen(false);
                    }}
                    className={`pangolin-btn pangolin-btn-sm ${
                      themesOpen ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                    }`}
                  >
                    <Palette size={13} />
                    {t.themes}
                  </button>
                  {themesOpen && (
                    <div
                      role="dialog"
                      aria-label={t.themesPanelTitle}
                      className="absolute right-0 top-full z-50 mt-2 w-72 rounded-[12px] border border-[var(--border)] bg-[var(--surface-solid)] p-4 text-[var(--text)] shadow-2xl"
                    >
                      <div className="mb-2 flex items-center justify-between border-b border-[var(--border-subtle)] pb-2">
                        <strong className="text-[0.88rem] text-[var(--text)]">{t.themes}</strong>
                        <button
                          type="button"
                          onClick={() => setThemesOpen(false)}
                          className="rounded p-1 text-[var(--muted)] hover:bg-[var(--secondary-hover)] hover:text-[var(--text)]"
                          aria-label="Fechar temas"
                        >
                          <X size={13} />
                        </button>
                      </div>
                      <div className="grid grid-cols-2 gap-2">
                        <button
                          type="button"
                          onClick={() => setTheme('black')}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'black' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          <Moon size={13} />
                          Black
                        </button>
                        <button
                          type="button"
                          onClick={() => setTheme('white')}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'white' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          <Sun size={13} />
                          White
                        </button>
                        <button
                          type="button"
                          onClick={() => setTheme('high-contrast')}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'high-contrast' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          WCAG AAA
                        </button>
                        <button
                          type="button"
                          onClick={() => setTheme('system')}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'system' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          Auto (SO)
                        </button>
                      </div>
                      <div className="mt-3 flex items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-3 text-[0.78rem] text-[var(--muted)]">
                        <label htmlFor="quickFontSizeRange">Fonte ({fontSizePx}px)</label>
                        <input
                          id="quickFontSizeRange"
                          type="range"
                          min={14}
                          max={20}
                          value={fontSizePx}
                          onChange={(e) => setFontSizePx(Number(e.target.value))}
                          className="w-28 accent-[var(--primary)]"
                        />
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setThemesOpen(false);
                          setPanelMode('themes');
                        }}
                        className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm mt-3 w-full text-[0.76rem]"
                      >
                        Configurações avançadas…
                      </button>
                    </div>
                  )}
                </div>
                <div className="relative">
                  <button
                    type="button"
                    onClick={() => {
                      setLocaleMenuOpen((o) => !o);
                      setThemesOpen(false);
                    }}
                    className={`pangolin-btn pangolin-btn-sm ${
                      localeMenuOpen ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                    }`}
                    aria-label="Switch language"
                  >
                    <Globe size={13} />
                    {LOCALE_LABELS[locale]}
                  </button>
                  {localeMenuOpen && (
                    <div
                      role="menu"
                      aria-label="Idiomas"
                      className="absolute right-0 top-full z-50 mt-2 flex w-40 flex-col gap-1 rounded-[10px] border border-[var(--border)] bg-[var(--surface-solid)] p-1.5 text-[var(--text)] shadow-2xl"
                    >
                      {(Object.entries(LOCALE_LABELS) as Array<[Locale, string]>).map(([code, label]) => (
                        <button
                          key={code}
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setLocale(code);
                            setLocaleMenuOpen(false);
                          }}
                          className={`pangolin-btn pangolin-btn-sm justify-start ${
                            locale === code ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => void lockVault()}
                  className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                  title={`Bloqueio automático em ${Math.max(
                    0,
                    Math.ceil((AUTO_LOCK_MS - (nowMs - lastActivityAt)) / 1000)
                  )}s`}
                >
                  <span className="relative inline-flex h-[18px] w-[18px] items-center justify-center">
                    <svg className="absolute inset-0 -rotate-90" viewBox="0 0 20 20" aria-hidden="true">
                      <circle
                        cx="10"
                        cy="10"
                        r="8.5"
                        fill="none"
                        stroke="currentColor"
                        strokeOpacity="0.25"
                        strokeWidth="1.5"
                      />
                      <circle
                        cx="10"
                        cy="10"
                        r="8.5"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.5"
                        strokeDasharray={53.4}
                        strokeDashoffset={
                          53.4 * Math.min(1, Math.max(0, (nowMs - lastActivityAt) / AUTO_LOCK_MS))
                        }
                      />
                    </svg>
                    <Lock size={10} />
                  </span>
                  {t.lock}
                </button>
              </div>
            </div>
          </header>

          {availableUpdate && (
            <div className="mx-5 mt-4 flex flex-wrap items-center justify-between gap-3 rounded-[12px] border border-[var(--border)] bg-[var(--surface)] px-4 py-3 text-[0.84rem]">
              <div className="flex flex-col gap-0.5">
                <strong className="text-[var(--text)]">
                  Nova versão v{availableUpdate.version} disponível
                </strong>
                <span className="text-[var(--muted)]">
                  Um backup criptografado do cofre será salvo automaticamente antes de aplicar a atualização.
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={updateProgress !== null}
                  onClick={() => {
                    setUpdateProgress(0);
                    void availableUpdate
                      .install((pct) => setUpdateProgress(pct))
                      .catch(() => setUpdateProgress(null));
                  }}
                  className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                >
                  {updateProgress !== null ? `Atualizando (${updateProgress}%)…` : 'Atualizar agora'}
                </button>
                <button
                  type="button"
                  disabled={updateProgress !== null}
                  onClick={() => setAvailableUpdate(null)}
                  className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                >
                  Depois
                </button>
              </div>
            </div>
          )}

          {newVaultRecoveryKey && (
            <div className="mx-5 mt-4 rounded-[12px] border border-[var(--warning)] bg-[var(--surface)] p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-col gap-1">
                  <strong className="text-[0.95rem] text-[var(--text)]">
                    {t.recoveryBannerTitle}
                  </strong>
                  <p className="text-[0.82rem] text-[var(--muted)]">{t.recoveryBannerDesc}</p>
                  <code className="font-pangolin-mono mt-1 rounded bg-[var(--well-bg)] px-3 py-2 text-[0.85rem] text-[var(--text)]">
                    {newVaultRecoveryKey}
                  </code>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleCopyPanelText(newVaultRecoveryKey)}
                    className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                  >
                    <Copy size={13} />
                    {panelCopied ? t.copied : t.copyPassword}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadEmergencyKit(newVaultRecoveryKey)}
                    className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                  >
                    Kit de Emergência (.html)
                  </button>
                  <button
                    type="button"
                    onClick={() => setNewVaultRecoveryKey(null)}
                    className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                  >
                    {t.recoverySavedBtn}
                  </button>
                </div>
              </div>
            </div>
          )}

          {panelMode === 'none' ? (
            <main
              className={`grid grid-cols-1 gap-4 p-5 ${
                threeColLayout ? 'lg:grid-cols-[220px_320px_1fr]' : 'md:grid-cols-[320px_1fr]'
              }`}
            >
            {threeColLayout && (
              <aside className="pangolin-glass-card flex flex-col gap-2 self-start rounded-[12px] p-4 text-[0.85rem]">
                <strong className="text-[var(--text)]">Pastas (Arraste itens aqui)</strong>
                <button
                  type="button"
                  onClick={() => setFolderFilter('all')}
                  className={`pangolin-btn pangolin-btn-sm justify-start ${
                    folderFilter === 'all' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                  }`}
                >
                  Todas ({items.length})
                </button>
                {availableFolders.map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setFolderFilter(f)}
                    onDragOver={(e) => e.preventDefault()}
                    onDrop={(e) => {
                      const draggedId = e.dataTransfer.getData('text/plain');
                      if (draggedId) {
                        setFoldersMap((prev) => {
                          const next = { ...prev, [draggedId]: f };
                          localStorage.setItem('pangolin-folders', JSON.stringify(next));
                          return next;
                        });
                      }
                    }}
                    className={`pangolin-btn pangolin-btn-sm justify-start ${
                      folderFilter === f ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </aside>
            )}
            <section
              aria-labelledby="form-heading"
              className="pangolin-glass-card flex flex-col gap-[10px] self-start rounded-[12px] p-[18px]"
            >
              <div className="flex items-center justify-between">
                <h2 id="form-heading" className="text-[1.1rem] font-bold leading-[1.3] text-[var(--text)]">
                  {editingId ? t.editCredential : t.newCredential}
                </h2>
                {editingId && (
                  <button
                    type="button"
                    onClick={handleResetForm}
                    className="text-[0.75rem] font-medium text-[var(--muted)] hover:text-[var(--text)]"
                  >
                    {t.cancelEdit}
                  </button>
                )}
              </div>

              <form onSubmit={handleFormSubmit} className="flex flex-col gap-[10px]" noValidate>
                <div className="flex flex-col gap-1">
                  <label htmlFor="itemKind" className="text-[0.85rem] text-[var(--muted)]">
                    Tipo de Item
                  </label>
                  <select
                    id="itemKind"
                    value={itemKind}
                    onChange={(e) => setItemKind(e.target.value)}
                    className="pangolin-input text-[0.85rem]"
                  >
                    <option value="login">Login</option>
                    <option value="note">Nota Segura</option>
                    <option value="card">Cartão</option>
                    <option value="identity">Identidade / Documento</option>
                    <option value="ssh">Chave SSH</option>
                    <option value="gpg">Chave GPG</option>
                    <option value="api">API / .env</option>
                    <option value="license">Licença de Software</option>
                    <option value="db">Banco de Dados</option>
                    <option value="wifi">Wi-Fi</option>
                  </select>
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemTitle" className="text-[0.85rem] text-[var(--muted)]">
                    {t.titleLabel}
                  </label>
                  <input
                    id="itemTitle"
                    type="text"
                    value={itemTitle}
                    onChange={(e) => {
                      setItemTitle(e.target.value);
                      setFormErrors((prev) => ({ ...prev, title: false }));
                    }}
                    placeholder="GitHub"
                    aria-invalid={formErrors.title ? 'true' : 'false'}
                    className="pangolin-input"
                  />
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemUser" className="text-[0.85rem] text-[var(--muted)]">
                    {t.usernameLabel}
                  </label>
                    <input
                      id="itemUser"
                      type="text"
                      value={itemUser}
                      onChange={(e) => {
                        setItemUser(e.target.value);
                        setFormErrors((prev) => ({ ...prev, username: false }));
                      }}
                      placeholder="dev@company.com"
                      aria-invalid={formErrors.username ? 'true' : 'false'}
                      className="pangolin-input"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        const rand = Math.random().toString(36).slice(2, 8);
                        setItemUser(`pangolin.${rand}@relay.local`);
                      }}
                      className="self-start text-[0.72rem] text-[var(--muted)] hover:text-[var(--text)] hover:underline"
                    >
                      + Gerar e-mail alias aleatório
                    </button>
                </div>

                <div className="flex flex-col gap-1">
                  <label htmlFor="itemDomain" className="text-[0.85rem] text-[var(--muted)]">
                    {t.domainLabel}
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
                    {t.passwordLabel}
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
                        className="rounded p-1.5 text-[var(--muted)] hover:bg-[var(--secondary-hover)] hover:text-[var(--text)]"
                      >
                        {showFormPass ? <EyeOff size={15} /> : <Eye size={15} />}
                      </button>
                      <button
                        type="button"
                        title="Gerar senha forte"
                        aria-label="Gerar senha forte"
                        onClick={async () => {
                          const next = await generateStrongPassword(genOpts);
                          setItemPass(next);
                          setShowFormPass(true);
                          setFormErrors((prev) => ({ ...prev, password: false }));
                        }}
                        className="rounded p-1.5 text-[var(--text)] hover:bg-[var(--secondary-hover)]"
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

                <details
                  open={Boolean(editingId || itemTotp || itemTags || itemFolder || customFieldsInput)}
                  className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--well-bg)] p-2.5"
                >
                  <summary className="cursor-pointer select-none text-[0.82rem] font-medium text-[var(--text)]">
                    Mais opções (2FA, Tags, Pasta, Campos)
                  </summary>
                  <div className="mt-2.5 flex flex-col gap-[10px]">
                    <div className="flex flex-col gap-1">
                      <label htmlFor="itemTotp" className="text-[0.85rem] text-[var(--muted)]">
                        {t.totpLabel}
                      </label>
                      <input
                        id="itemTotp"
                        type="text"
                        value={itemTotp}
                        onChange={(e) => {
                          const val = e.target.value;
                          if (val.startsWith('otpauth://')) {
                            try {
                              const u = new URL(val);
                              const sec = u.searchParams.get('secret');
                              if (sec) {
                                setItemTotp(sec.toUpperCase());
                                return;
                              }
                            } catch {
                              // fallback raw
                            }
                          }
                          setItemTotp(val);
                        }}
                        placeholder="JBSWY3DPEHPK3PXP ou otpauth://..."
                        className="pangolin-input font-pangolin-mono text-[0.85rem]"
                      />
                    </div>

                    <div className="flex flex-col gap-1">
                      <label htmlFor="itemTags" className="text-[0.85rem] text-[var(--muted)]">
                        {t.tagsLabel}
                      </label>
                      <input
                        id="itemTags"
                        type="text"
                        value={itemTags}
                        onChange={(e) => setItemTags(e.target.value)}
                        placeholder="infra, work"
                        className="pangolin-input"
                      />
                      {availableTags.length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-1">
                          {availableTags.slice(0, 8).map((tag) => {
                            const current = itemTags
                              .split(',')
                              .map((s) => s.trim())
                              .filter(Boolean);
                            const active = current.includes(tag);
                            return (
                              <button
                                key={tag}
                                type="button"
                                onClick={() => {
                                  const next = active
                                    ? current.filter((x) => x !== tag)
                                    : [...current, tag];
                                  setItemTags(next.join(', '));
                                }}
                                className={`rounded px-2 py-0.5 text-[0.72rem] border ${
                                  active
                                    ? 'border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-text)]'
                                    : 'border-[var(--border)] bg-[var(--secondary)] text-[var(--text)] hover:bg-[var(--secondary-hover)]'
                                }`}
                              >
                                #{tag}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-col gap-1">
                      <label htmlFor="itemFolder" className="text-[0.85rem] text-[var(--muted)]">
                        Pasta (opcional)
                      </label>
                      <input
                        id="itemFolder"
                        type="text"
                        list="existing-folders"
                        value={itemFolder}
                        onChange={(e) => setItemFolder(e.target.value)}
                        placeholder="Trabalho / Pessoal"
                        className="pangolin-input"
                      />
                      <datalist id="existing-folders">
                        {availableFolders.map((f) => (
                          <option key={f} value={f} />
                        ))}
                      </datalist>
                    </div>

                    <div className="flex flex-col gap-1">
                      <label htmlFor="itemCustomFields" className="text-[0.85rem] text-[var(--muted)]">
                        Campos Personalizados (chave=valor)
                      </label>
                      <input
                        id="itemCustomFields"
                        type="text"
                        value={customFieldsInput}
                        onChange={(e) => setCustomFieldsInput(e.target.value)}
                        placeholder="env=prod, pin=1234"
                        className="pangolin-input font-pangolin-mono text-[0.82rem]"
                      />
                    </div>
                  </div>
                </details>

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

                {editingId && (() => {
                  const currentEditItem = items.find((it) => it.id === editingId);
                  const history = currentEditItem?.passwordHistory ?? [];
                  if (history.length === 0) return null;
                  return (
                    <div className="pangolin-glass-well flex flex-col gap-1.5 rounded-[8px] p-2.5 text-[0.8rem]">
                      <div className="font-semibold text-[var(--muted)]">
                        Histórico de Senhas ({history.length})
                      </div>
                      <div className="flex max-h-[110px] flex-col gap-1 overflow-y-auto">
                        {history.map((entry, idx) => (
                          <div key={`${entry.at}-${idx}`} className="flex items-center justify-between gap-2">
                            <span className="font-pangolin-mono truncate text-[var(--text)]">
                              [{entry.at.slice(0, 10)}] ••••••••
                            </span>
                            <button
                              type="button"
                              onClick={() => {
                                setItemPass(entry.pw);
                                setShowFormPass(true);
                              }}
                              className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                            >
                              Restaurar
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })()}

                <div className="flex items-center gap-2 pt-1">
                  <button type="submit" className="pangolin-btn pangolin-btn-primary flex-1">
                    {editingId ? t.updateCredential : t.saveCredential}
                  </button>
                  <button
                    type="button"
                    onClick={handleResetForm}
                    className="pangolin-btn pangolin-btn-secondary"
                  >
                    {t.clear}
                  </button>
                </div>
              </form>
            </section>

            <section
              aria-labelledby="vault-list-heading"
              className="pangolin-glass-card flex min-w-0 flex-col gap-[10px] rounded-[12px] p-[18px]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 id="vault-list-heading" className="text-[1.1rem] font-bold leading-[1.3] text-[var(--text)]">
                    {t.vaultHeading}
                  </h2>
                  <button
                    type="button"
                    onClick={() => setOnlyFavorites((v) => !v)}
                    className={`pangolin-btn pangolin-btn-sm ${
                      onlyFavorites ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                    }`}
                    title="Filter favorites"
                  >
                    <Star size={12} fill={onlyFavorites ? 'currentColor' : 'none'} />
                  </button>
                  <button
                    type="button"
                    onClick={() => setCompactMode((v) => !v)}
                    className={`pangolin-btn pangolin-btn-sm ${
                      compactMode ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                    }`}
                    title="Toggle compact mode"
                  >
                    {compactMode ? 'Compacto' : 'Confortável'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setThreeColLayout((v) => !v)}
                    className={`pangolin-btn pangolin-btn-sm ${
                      threeColLayout ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                    }`}
                    title="Layout 3 colunas + Drag & Drop"
                  >
                    3 Col
                  </button>
                  <select
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value as 'all' | 'weak' | 'no-totp')}
                    className="pangolin-input py-1 px-2 text-[0.78rem]"
                    aria-label="Filter by status"
                  >
                    <option value="all">Todos</option>
                    <option value="weak">Fracas</option>
                    <option value="no-totp">Sem TOTP</option>
                  </select>
                  {availableFolders.length > 0 && (
                    <select
                      value={folderFilter}
                      onChange={(e) => setFolderFilter(e.target.value)}
                      className="pangolin-input py-1 px-2 text-[0.78rem]"
                      aria-label="Filter by folder"
                    >
                      <option value="all">Todas Pastas</option>
                      {availableFolders.map((f) => (
                        <option key={f} value={f}>
                          {f}
                        </option>
                      ))}
                    </select>
                  )}
                  <select
                    value={sortBy}
                    onChange={(e) => setSortBy(e.target.value as 'recent' | 'az')}
                    className="pangolin-input py-1 px-2 text-[0.78rem]"
                    aria-label="Sort credentials"
                  >
                    <option value="recent">Recentes</option>
                    <option value="az">A–Z</option>
                  </select>
                  <select
                    value={kindFilter}
                    onChange={(e) => setKindFilter(e.target.value)}
                    className="pangolin-input py-1 px-2 text-[0.78rem]"
                    aria-label="Filter by type"
                  >
                    <option value="all">Todos Tipos</option>
                    <option value="login">Login</option>
                    <option value="note">Nota</option>
                    <option value="card">Cartão</option>
                    <option value="ssh">SSH</option>
                    <option value="api">API</option>
                    <option value="wifi">Wi-Fi</option>
                  </select>
                  <button
                    type="button"
                    onClick={() => setShowTrash((v) => !v)}
                    className={`pangolin-btn pangolin-btn-sm ${
                      showTrash ? 'pangolin-btn-danger' : 'pangolin-btn-secondary'
                    }`}
                    title="Lixeira (30 dias)"
                  >
                    <Trash2 size={12} />
                    {trashItems.length}
                  </button>
                </div>
                <span className="font-pangolin-mono text-[0.75rem] text-[var(--muted)]">
                  {filteredItems.length} {filteredItems.length === 1 ? t.itemSingular : t.itemPlural}
                </span>
              </div>

              {showTrash && (
                <div className="pangolin-glass-well flex flex-col gap-2 rounded-[8px] p-3 text-[0.82rem]">
                  <div className="flex items-center justify-between">
                    <strong className="text-[var(--text)]">Lixeira ({trashItems.length}) · Retenção 30 dias</strong>
                    {trashItems.length > 0 && (
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            await emptyVaultTrash();
                            setTrashItems([]);
                            setUndoDeleted(null);
                          } catch (error) {
                            setFormFeedback(String(error));
                          }
                        }}
                        className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                      >
                        Esvaziar Lixeira
                      </button>
                    )}
                  </div>
                  {trashItems.length === 0 ? (
                    <p className="text-[var(--muted)]">Lixeira vazia.</p>
                  ) : (
                    trashItems.map((entry) => (
                      <div key={entry.id} className="flex items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-1.5">
                        <span className="truncate text-[var(--text)]">
                          {entry.title} <span className="text-[var(--muted)]">({entry.deleted_at.slice(0, 10)})</span>
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleRestoreItem(entry.id)}
                          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        >
                          Restaurar
                        </button>
                      </div>
                    ))
                  )}
                </div>
              )}

              {filteredItems.length === 0 ? (
                <div className="pangolin-glass-well flex flex-col items-center justify-center gap-3 rounded-[8px] px-6 py-12 text-center">
                  <p className="text-[0.95rem] font-medium text-[var(--text)]">{t.emptyTitle}</p>
                  <p className="text-[0.85rem] text-[var(--muted)]">{t.emptyHint}</p>
                  {searchQuery ? (
                    <button
                      type="button"
                      onClick={() => setSearchQuery('')}
                      className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                    >
                      {t.clearSearch}
                    </button>
                  ) : (
                    items.length === 0 && (
                      <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
                        <button
                          type="button"
                          onClick={() => setPanelMode('export')}
                          className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                        >
                          Importar do Chrome / Bitwarden
                        </button>
                        <button
                          type="button"
                          onClick={() => setPanelMode('generator')}
                          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        >
                          Criar primeira senha forte
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDownloadEmergencyKit()}
                          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        >
                          Baixar Kit de Emergência
                        </button>
                      </div>
                    )
                  )}
                </div>
              ) : (
                <ul className="flex flex-col gap-2.5" data-testid="vault-item-list">
                  {filteredItems.map((item) => {
                    const isRevealed = !!revealedIds[item.id];
                    const isCopied = copiedTimer?.id === item.id;
                    const isConfirmingDelete = confirmDeleteId === item.id;
                    const totp = item.totpSecret ? totpCache[item.id] : undefined;

                    if (item.secureNote !== undefined) {
                      return (
                        <li key={item.id} className="pangolin-glass-row rounded-[10px] p-3">
                          <details>
                            <summary>{item.title}</summary>
                            <pre className="whitespace-pre-wrap break-words">{item.secureNote}</pre>
                          </details>
                          <button type="button" className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                            onClick={() => isConfirmingDelete ? void handleDeleteItem(item.id) : setConfirmDeleteId(item.id)}>
                            {isConfirmingDelete ? t.confirm : t.delete}
                          </button>
                        </li>
                      );
                    }

                    return (
                      <li
                        key={item.id}
                        draggable
                        onDragStart={(e) => e.dataTransfer.setData('text/plain', item.id)}
                        className={`item-row pangolin-glass-row flex flex-wrap items-center justify-between gap-3 rounded-[10px] px-3 ${
                          compactMode ? 'py-1.5' : 'py-2.5'
                        }`}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => toggleFavorite(item.id)}
                              className="text-[var(--muted)] hover:text-[var(--warning)]"
                              aria-label="Toggle favorite"
                            >
                              <Star
                                size={14}
                                fill={favoriteIds[item.id] ? 'var(--warning)' : 'none'}
                                color={favoriteIds[item.id] ? 'var(--warning)' : 'currentColor'}
                              />
                            </button>
                            <button
                              type="button"
                              onClick={() => handleLoadForEdit(item)}
                              className="truncate text-left text-[0.95rem] font-semibold text-[var(--text)] hover:underline"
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

                          <p className="flex items-center gap-1.5 truncate text-[0.85rem] leading-[1.45] text-[var(--muted)]">
                            <span className="truncate">
                              {item.username} <span aria-hidden="true">·</span> {item.domain}
                            </span>
                            {item.domain && item.domain.startsWith('http://') && (
                              <span className="rounded bg-[var(--warning)]/20 px-1.5 py-0.5 text-[0.68rem] font-semibold text-[var(--warning)]">
                                HTTP
                              </span>
                            )}
                            {item.domain && !item.domain.startsWith('androidapp://') && (
                              <a
                                href={
                                  item.domain.startsWith('http')
                                    ? item.domain
                                    : `https://${item.domain}`
                                }
                                target="_blank"
                                rel="noopener noreferrer"
                                className="shrink-0 text-[var(--muted)] hover:text-[var(--text)]"
                                title="Abrir URL"
                              >
                                <ExternalLink size={12} />
                              </a>
                            )}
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
                                className="rounded p-1 text-[var(--muted)] hover:bg-[var(--secondary-hover)] hover:text-[var(--text)]"
                              >
                                {isRevealed ? <EyeOff size={13} /> : <Eye size={13} />}
                              </button>
                            </div>

                            {totp === null && <span role="status">TOTP indisponível</span>}
                          {totp && (
                              <button
                                type="button"
                                onClick={() =>
                                  handleCopyPassword(`${item.id}-totp`, totp.code.replace(/\s+/g, ''))
                                }
                                className="flex items-center gap-1.5 rounded px-1.5 py-0.5 text-[var(--muted)] hover:bg-[var(--secondary-hover)]"
                                title="Copiar TOTP (1 clique)"
                              >
                                <span>TOTP</span>
                                <span className="font-pangolin-mono font-semibold text-[var(--text)]">
                                  {totp.code}
                                </span>
                                <span className="font-pangolin-mono text-[var(--muted)]">
                                  ({totp.remainingSec}s)
                                </span>
                              </button>
                            )}
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-2">
                          {kindsMap[item.id] === 'ssh' && (
                            <button
                              type="button"
                              onClick={() => handleCopyPassword(`${item.id}-ssh`, item.username || item.password)}
                              className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                              title="Exportar Chave Pública SSH (1 clique)"
                            >
                              SSH Pub
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleCopyPassword(item.id, item.password)}
                            className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                            style={
                              isCopied
                                ? { color: 'var(--success)', borderColor: 'var(--success)' }
                                : undefined
                            }
                          >
                            {isCopied ? <Check size={13} /> : <Copy size={13} />}
                            {isCopied ? `${t.copied} (${copiedTimer.seconds}s)` : t.copyPassword}
                          </button>

                          {isConfirmingDelete ? (
                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => void handleDeleteItem(item.id)}
                                className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                              >
                                {t.confirm}
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                              >
                                {t.cancel}
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(item.id)}
                              className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                            >
                              <Trash2 size={13} />
                              {t.delete}
                            </button>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
            </main>
          ) : (
            <main className="p-5">
              <section
                ref={panelOutputRef}
                id="panelOutput"
                className="pangolin-glass-card flex flex-col gap-3 rounded-[12px] p-[18px]"
              >
                <div className="flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
                  <h3 className="text-[1.1rem] font-bold leading-[1.3] text-[var(--text)]">
                    {panelMode === 'generator' && t.generatorPanelTitle}
                    {panelMode === 'audit' && t.auditPanelTitle}
                    {panelMode === 'export' && t.exportPanelTitle}
                    {panelMode === 'themes' && t.themesPanelTitle}
                  </h3>
                  <button
                    type="button"
                    onClick={() => setPanelMode('none')}
                    className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                  >
                    <X size={13} />
                    Voltar ao Cofre (Esc)
                  </button>
                </div>

                {panelMode === 'themes' && (
                  <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                    <div className="pangolin-glass-well flex flex-col gap-3 rounded-[8px] p-4">
                      <h4 className="text-[0.95rem] font-semibold text-[var(--text)]">
                        {t.defaultPaletteTitle}
                      </h4>
                      <p className="text-[0.82rem] text-[var(--muted)]">{t.defaultPaletteDesc}</p>
                      <div className="flex flex-wrap gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => setTheme('black')}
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
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'white' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          <Sun size={14} />
                          White
                        </button>
                        <button
                          type="button"
                          onClick={() => setTheme('high-contrast')}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'high-contrast' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          WCAG AAA
                        </button>
                        <button
                          type="button"
                          onClick={() => setTheme('system')}
                          className={`pangolin-btn pangolin-btn-sm ${
                            theme === 'system' ? 'pangolin-btn-primary' : 'pangolin-btn-secondary'
                          }`}
                        >
                          Auto (SO)
                        </button>
                      </div>
                      <div className="flex items-center justify-between gap-2 pt-1 text-[0.82rem] text-[var(--muted)]">
                        <label htmlFor="fontSizeRange">Zoom / Fonte ({fontSizePx}px)</label>
                        <input
                          id="fontSizeRange"
                          type="range"
                          min={14}
                          max={20}
                          value={fontSizePx}
                          onChange={(e) => setFontSizePx(Number(e.target.value))}
                          className="accent-[var(--primary)]"
                        />
                      </div>
                      <div className="flex items-center justify-between gap-2 pt-1 text-[0.82rem] text-[var(--muted)]">
                        <label htmlFor="lockKeyInput">Atalho Bloquear (Ctrl+Tecla)</label>
                        <input
                          id="lockKeyInput"
                          type="text"
                          maxLength={1}
                          value={lockShortcutKey.toUpperCase()}
                          onChange={(e) => {
                            const k = (e.target.value || 'l').toLowerCase();
                            setLockShortcutKey(k);
                            localStorage.setItem('pangolin-lock-key', k);
                          }}
                          className="pangolin-input w-12 py-0.5 text-center font-pangolin-mono text-[0.8rem]"
                        />
                      </div>
                      <div className="flex flex-wrap items-center gap-2 border-t border-[var(--border-subtle)] pt-2 text-[0.78rem] text-[var(--muted)]">
                        <span>Argon2id:</span>
                        <label className="flex items-center gap-1">
                          MiB
                          <input
                            type="number"
                            min={16}
                            max={512}
                            value={argonMemMiB}
                            onChange={(e) => setArgonMemMiB(Number(e.target.value))}
                            className="pangolin-input w-16 py-0.5 text-[0.78rem]"
                          />
                        </label>
                        <label className="flex items-center gap-1">
                          Iter
                          <input
                            type="number"
                            min={1}
                            max={10}
                            value={argonIters}
                            onChange={(e) => setArgonIters(Number(e.target.value))}
                            className="pangolin-input w-12 py-0.5 text-[0.78rem]"
                          />
                        </label>
                        <label className="flex items-center gap-1">
                          Thr
                          <input
                            type="number"
                            min={1}
                            max={8}
                            value={argonThreads}
                            onChange={(e) => setArgonThreads(Number(e.target.value))}
                            className="pangolin-input w-12 py-0.5 text-[0.78rem]"
                          />
                        </label>
                      </div>
                      <label className="mt-2 flex cursor-pointer items-center gap-2 border-t border-[var(--border-subtle)] pt-2 text-[0.82rem] text-[var(--muted)]">
                        <input
                          type="checkbox"
                          checked={contentProtected}
                          onChange={(e) => {
                            const next = e.target.checked;
                            setContentProtected(next);
                            void toggleContentProtection(next).catch(() => {});
                          }}
                          className="accent-[var(--primary)]"
                        />
                        <span>Anti-Screenshot / Screen Capture Protection</span>
                      </label>
                      <label className="flex cursor-pointer items-center gap-2 text-[0.82rem] text-[var(--muted)]">
                        <input
                          type="checkbox"
                          checked={autoDestructEnabled}
                          onChange={(e) => {
                            const next = e.target.checked;
                            setAutoDestructEnabled(next);
                            localStorage.setItem('pangolin-autodestruct', next ? '1' : '0');
                          }}
                          className="accent-[var(--danger)]"
                        />
                        <span>Auto-Destruição após 5 tentativas falhas</span>
                      </label>
                      <label className="flex cursor-pointer items-center gap-2 text-[0.82rem] text-[var(--muted)]">
                        <input
                          type="checkbox"
                          checked={lockOnHide}
                          onChange={(e) => {
                            const next = e.target.checked;
                            setLockOnHide(next);
                            localStorage.setItem('pangolin-lock-hide', next ? '1' : '0');
                          }}
                          className="accent-[var(--primary)]"
                        />
                        <span>Bloquear ao ocultar/suspender janela</span>
                      </label>
                      <div className="flex items-center gap-2 pt-1">
                        <input
                          type="password"
                          value={newDuressInput}
                          onChange={(e) => setNewDuressInput(e.target.value)}
                          placeholder={duressHash ? 'Duress Password ativa (alterar)' : 'Senha de Coação (Cofre Oculto)'}
                          className="pangolin-input flex-1 py-1 text-[0.8rem]"
                        />
                        <button
                          type="button"
                          onClick={async () => {
                            if (newDuressInput.length < 4) return;
                            const buf = await crypto.subtle.digest(
                              'SHA-256',
                              new TextEncoder().encode(`pangolin-duress:${newDuressInput}`)
                            );
                            const hex = Array.from(new Uint8Array(buf))
                              .map((b) => b.toString(16).padStart(2, '0'))
                              .join('');
                            localStorage.setItem('pangolin-duress-hash', hex);
                            setDuressHash(hex);
                            setNewDuressInput('');
                            appendSecLog('duress_password_configured');
                          }}
                          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        >
                          Salvar Coação
                        </button>
                      </div>
                      <div className="flex items-center gap-2 border-t border-[var(--border-subtle)] pt-2">
                        <input
                          type="password"
                          maxLength={8}
                          value={newPinInput}
                          onChange={(e) => setNewPinInput(e.target.value.replace(/\D/g, ''))}
                          placeholder={quickPinHash ? 'PIN ativo (alterar)' : 'Definir PIN rápido (4-8 dígitos)'}
                          className="pangolin-input flex-1 py-1 text-[0.8rem]"
                        />
                        <button
                          type="button"
                          onClick={async () => {
                            if (newPinInput.length < 4) return;
                            const buf = await crypto.subtle.digest(
                              'SHA-256',
                              new TextEncoder().encode(`pangolin-pin:${newPinInput}`)
                            );
                            const hex = Array.from(new Uint8Array(buf))
                              .map((b) => b.toString(16).padStart(2, '0'))
                              .join('');
                            localStorage.setItem('pangolin-pin-hash', hex);
                            setQuickPinHash(hex);
                            setNewPinInput('');
                            setPinAttempts(0);
                            appendSecLog('quick_pin_configured');
                          }}
                          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        >
                          Salvar PIN
                        </button>
                      </div>
                    </div>

                    <div className="pangolin-glass-well flex flex-col justify-between gap-3 rounded-[8px] p-4">
                      <div className="flex flex-col gap-1.5">
                        <h4 className="text-[0.95rem] font-semibold text-[var(--text)]">
                          {t.customThemesTitle}
                        </h4>
                        <div className="grid grid-cols-2 gap-2 pt-1 text-[0.8rem]">
                          {(['bg', 'surface', 'text', 'primary'] as const).map((field) => (
                            <label key={field} className="flex items-center justify-between gap-2 text-[var(--muted)]">
                              <span className="uppercase">{field}</span>
                              <input
                                type="color"
                                value={customTheme[field]}
                                onChange={(e) => {
                                  const next = { ...customTheme, [field]: e.target.value };
                                  setCustomTheme(next);
                                  applyCustomThemeVars(next);
                                }}
                                className="h-6 w-10 cursor-pointer rounded border border-[var(--border)] bg-transparent"
                              />
                            </label>
                          ))}
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => applyCustomThemeVars()}
                          className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                        >
                          Aplicar
                        </button>
                        <button
                          type="button"
                          onClick={clearCustomThemeVars}
                          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        >
                          Resetar
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            const blob = new Blob([JSON.stringify(customTheme, null, 2)], {
                              type: 'application/json',
                            });
                            const url = URL.createObjectURL(blob);
                            const a = document.createElement('a');
                            a.href = url;
                            a.download = 'pangolin-theme.json';
                            a.click();
                            URL.revokeObjectURL(url);
                          }}
                          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                        >
                          Exportar JSON
                        </button>
                        <label className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm cursor-pointer">
                          Importar JSON
                          <input
                            type="file"
                            accept=".json,application/json"
                            className="hidden"
                            onChange={async (e) => {
                              const file = e.target.files?.[0];
                              if (!file) return;
                              try {
                                const parsed = JSON.parse(await file.text());
                                const next = { ...customTheme, ...parsed };
                                setCustomTheme(next);
                                applyCustomThemeVars(next);
                              } catch {
                                // ignore invalid theme json
                              }
                            }}
                          />
                        </label>
                      </div>
                    </div>

                    <form
                      onSubmit={handleChangeMasterPassword}
                      className="pangolin-glass-well flex flex-col gap-2.5 rounded-[8px] p-4"
                    >
                      <h4 className="text-[0.95rem] font-semibold text-[var(--text)]">
                        {t.changeMasterPwTitle}
                      </h4>
                      <input
                        type="password"
                        value={currentPwInput}
                        onChange={(e) => setCurrentPwInput(e.target.value)}
                        placeholder={t.currentMasterPwLabel}
                        className="pangolin-input text-[0.85rem]"
                      />
                      <input
                        type="password"
                        value={nextPwInput}
                        onChange={(e) => setNextPwInput(e.target.value)}
                        placeholder={t.newMasterPwLabel}
                        className="pangolin-input text-[0.85rem]"
                      />
                      {changePwFeedback && (
                        <p
                          className="text-[0.8rem]"
                          style={{ color: changePwFeedback.ok ? 'var(--success)' : 'var(--danger)' }}
                        >
                          {changePwFeedback.msg}
                        </p>
                      )}
                      <button type="submit" className="pangolin-btn pangolin-btn-primary pangolin-btn-sm self-start">
                        {t.changeMasterPwBtn}
                      </button>
                    </form>

                    <div className="pangolin-glass-well flex flex-col justify-between gap-3 rounded-[8px] p-4">
                      <div className="flex flex-col gap-1.5">
                        <h4 className="text-[0.95rem] font-semibold text-[var(--danger)]">
                          {t.resetVaultTitle}
                        </h4>
                        <p className="text-[0.82rem] text-[var(--muted)]">{t.resetVaultDesc}</p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {!confirmResetVault ? (
                          <button
                            type="button"
                            onClick={() => setConfirmResetVault(true)}
                            className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                          >
                            {t.resetVaultBtn}
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => void handleResetVault()}
                              className="pangolin-btn pangolin-btn-danger pangolin-btn-sm"
                            >
                              {t.resetVaultConfirmBtn}
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmResetVault(false)}
                              className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                            >
                              {t.cancel}
                            </button>
                          </>
                        )}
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
                          onClick={() => {
                            setItemPass(generatedPw);
                            setShowFormPass(true);
                            setPanelMode('none');
                          }}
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
                )}

                {panelMode === 'audit' && (
                  <div className="flex flex-col gap-3">
                    <div className="pangolin-glass-well flex flex-wrap items-center gap-6 rounded-[8px] px-4 py-3 text-[0.85rem]">
                      <div>
                        <span className="text-[var(--muted)]">Score: </span>
                        <strong className="font-pangolin-mono text-[var(--text)]">
                          {Math.max(
                            0,
                            100 -
                              auditSummary.weakCount * 15 -
                              auditSummary.reusedCount * 12 -
                              auditSummary.missingTotpCount * 3
                          )}
                          /100
                        </strong>
                      </div>
                      <div>
                        <span className="text-[var(--muted)]">{t.totalAnalyzed} </span>
                        <strong className="font-pangolin-mono text-[var(--text)]">
                          {auditSummary.totalItems}
                        </strong>
                      </div>
                      <div>
                        <span className="text-[var(--muted)]">{t.weakPasswords} </span>
                        <strong
                          className="font-pangolin-mono"
                          style={{ color: auditSummary.weakCount > 0 ? 'var(--danger)' : 'var(--success)' }}
                        >
                          {auditSummary.weakCount}
                        </strong>
                      </div>
                      <div>
                        <span className="text-[var(--muted)]">{t.reusedPasswords} </span>
                        <strong
                          className="font-pangolin-mono"
                          style={{ color: auditSummary.reusedCount > 0 ? 'var(--warning)' : 'var(--success)' }}
                        >
                          {auditSummary.reusedCount}
                        </strong>
                      </div>
                      <div>
                        <span className="text-[var(--muted)]">{t.noTotp} </span>
                        <strong className="font-pangolin-mono text-[var(--text)]">
                          {auditSummary.missingTotpCount}
                        </strong>
                      </div>
                      <button
                        type="button"
                        disabled={hibpChecking || items.length === 0}
                        onClick={async () => {
                          setHibpChecking(true);
                          const res: Record<string, number> = {};
                          for (const it of items) {
                            try {
                              res[it.id] = await checkHibpKAnonymity(it.password);
                            } catch {
                              res[it.id] = 0;
                            }
                          }
                          setHibpResults(res);
                          setHibpChecking(false);
                          appendSecLog('hibp_k_anonymity_scan');
                        }}
                        className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm ml-auto"
                      >
                        {hibpChecking ? 'Verificando HIBP...' : 'Verificar Vazamentos (HIBP)'}
                      </button>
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
                                {targetItem && finding.missingTotp && domainSupports2fa(targetItem.domain) && (
                                  <span className="rounded bg-[var(--warning)]/20 px-1.5 py-0.5 text-[0.68rem] font-semibold text-[var(--warning)]">
                                    2FA disponível
                                  </span>
                                )}
                                {(hibpResults[finding.itemId] ?? 0) > 0 && (
                                  <span className="rounded bg-[var(--danger)]/20 px-1.5 py-0.5 text-[0.68rem] font-semibold text-[var(--danger)]">
                                    HIBP: {hibpResults[finding.itemId]}x
                                  </span>
                                )}
                                {targetItem &&
                                  Date.now() - new Date(targetItem.updatedAt).getTime() >
                                    90 * 24 * 60 * 60 * 1000 && (
                                    <span className="rounded bg-[var(--warning)]/20 px-1.5 py-0.5 text-[0.68rem] font-semibold text-[var(--warning)]">
                                      &gt; 90d
                                    </span>
                                  )}
                              </div>
                              <div className="mt-1.5">
                                <EntropyMeter bits={finding.bits} />
                              </div>
                            </div>
                            {targetItem && (finding.isWeak || finding.isReused || finding.missingTotp) && (
                              <div className="flex flex-wrap items-center gap-1.5">
                                {targetItem.domain && (finding.isWeak || finding.isReused) && (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      const raw = targetItem.domain.trim();
                                      const href = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
                                      window.open(href, '_blank', 'noopener,noreferrer');
                                      handleLoadForEdit(targetItem);
                                      void regeneratePassword();
                                      setPanelMode('generator');
                                    }}
                                    className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                                  >
                                    Trocar agora
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => {
                                    handleLoadForEdit(targetItem);
                                    setPanelMode('none');
                                  }}
                                  className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                                >
                                  {t.fix}
                                </button>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>

                    {securityLogs.length > 0 && (
                      <div className="pangolin-glass-well rounded-[8px] p-3 text-[0.78rem]">
                        <div className="mb-1.5 font-semibold text-[var(--text)]">
                          Logs Locais de Segurança ({securityLogs.length})
                        </div>
                        <div className="flex max-h-[120px] flex-col gap-1 overflow-y-auto font-pangolin-mono text-[var(--muted)]">
                          {securityLogs.map((log, i) => (
                            <div key={`${log.ts}-${i}`}>
                              [{log.ts}] {log.event}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {panelMode === 'export' && (
                  <div className="flex flex-col gap-3">
                    <p className="text-[0.85rem] text-[var(--muted)]">{t.exportDesc}</p>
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
                        {panelCopied ? t.jsonCopied : t.copyJson}
                      </button>
                      <button
                        type="button"
                        onClick={handleDownloadBackup}
                        className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                      >
                        <Download size={14} />
                        {t.downloadJson}
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          const csv = await exportCsvVault();
                          if (!csv) return;
                          const blob = new Blob([csv], { type: 'text/csv' });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement('a');
                          a.href = url;
                          a.download = 'pangolin-export.csv';
                          a.click();
                          URL.revokeObjectURL(url);
                        }}
                        className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                      >
                        Export CSV
                      </button>
                      <label className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm cursor-pointer">
                        Import CSV
                        <input
                          type="file"
                          accept=".csv,text/csv"
                          className="hidden"
                          onChange={async (e) => {
                            const file = e.target.files?.[0];
                            if (!file) return;
                            try {
                              const count = await importCsvVault(await file.text());
                              setItems(await listVaultItems());
                              setCsvImportMsg(`+${count} credenciais importadas`);
                            } catch (error) {
                              setCsvImportMsg(String(error));
                            } finally {
                              e.target.value = '';
                            }
                          }}
                        />
                      </label>
                      {csvImportMsg && (
                        <span role="status" className="text-[0.8rem]">{csvImportMsg}</span>
                      )}
                    </div>
                    <div className="pangolin-glass-well mt-2 flex flex-col gap-2 rounded-[8px] p-3">
                      <strong className="text-[0.85rem] text-[var(--text)]">
                        Pangolin Send (Link Efêmero E2E)
                      </strong>
                      <div className="flex flex-wrap gap-2">
                        <input
                          type="text"
                          value={sendSecretInput}
                          onChange={(e) => setSendSecretInput(e.target.value)}
                          placeholder="Segredo para compartilhar com criptografia #key..."
                          className="pangolin-input flex-1 py-1 text-[0.82rem]"
                        />
                        <button
                          type="button"
                          onClick={async () => {
                            if (!sendSecretInput.trim()) return;
                            const keyBytes = crypto.getRandomValues(new Uint8Array(32));
                            const iv = crypto.getRandomValues(new Uint8Array(12));
                            const cryptoKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
                            const ct = await crypto.subtle.encrypt(
                              { name: 'AES-GCM', iv },
                              cryptoKey,
                              new TextEncoder().encode(sendSecretInput)
                            );
                            const b64 = (arr: Uint8Array) => btoa(String.fromCharCode(...arr));
                            const link = `pangolin://send/${b64(iv)}.${b64(new Uint8Array(ct))}#key=${b64(keyBytes)}`;
                            setSendGeneratedLink(link);
                            setSendSecretInput('');
                            appendSecLog('pangolin_send_created');
                          }}
                          className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
                        >
                          Gerar Send E2E
                        </button>
                      </div>
                      {sendGeneratedLink && (
                        <code className="font-pangolin-mono break-all rounded bg-[var(--bg)] p-2 text-[0.75rem] text-[var(--text)]">
                          {sendGeneratedLink}
                        </code>
                      )}
                    </div>
                  </div>
                )}
              </section>
            </main>
          )}

          {copiedTimer && copiedTimer.seconds > 0 && (
            <div
              role="status"
              className="fixed bottom-5 left-5 z-50 flex w-72 flex-col gap-2 rounded-[10px] border border-[var(--border)] bg-[var(--surface-solid)] px-4 py-2.5 shadow-lg"
            >
              <div className="flex items-center justify-between gap-2 text-[0.8rem] text-[var(--text)]">
                <span>Área de transferência limpa em {copiedTimer.seconds}s</span>
                <button
                  type="button"
                  onClick={() => void handleClearClipboardNow()}
                  className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm px-2 py-0.5 text-[0.74rem]"
                >
                  Limpar agora
                </button>
              </div>
              <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--well-bg)]">
                <div
                  className="h-full bg-[var(--primary)] transition-all duration-1000 ease-linear"
                  style={{ width: `${Math.min(100, (copiedTimer.seconds / 20) * 100)}%` }}
                />
              </div>
            </div>
          )}

          {undoDeleted && (
            <div className="fixed bottom-5 right-5 z-50 flex items-center gap-3 rounded-[10px] border border-[var(--border)] bg-[var(--surface-solid)] px-4 py-2.5 shadow-lg">
              <span className="text-[0.85rem] text-[var(--text)]">
                "{undoDeleted.title}" removido
              </span>
              <button
                type="button"
                onClick={() => void handleRestoreItem(undoDeleted.id)}
                className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
              >
                Desfazer
              </button>
            </div>
          )}

          {commandPaletteOpen && (
            <div
              className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 pt-24 px-4"
              onClick={() => setCommandPaletteOpen(false)}
            >
              <div
                className="pangolin-glass-card w-full max-w-[460px] rounded-[12px] p-4 flex flex-col gap-2"
                onClick={(e) => e.stopPropagation()}
              >
                <input
                  type="text"
                  autoFocus
                  value={commandQuery}
                  onChange={(e) => setCommandQuery(e.target.value)}
                  placeholder="Command Palette (Ctrl+Shift+P)..."
                  className="pangolin-input w-full text-[0.9rem]"
                />
                <div className="flex flex-col gap-1 pt-1">
                  {[
                    { label: t.audit, action: () => setPanelMode('audit') },
                    { label: t.generator, action: () => setPanelMode('generator') },
                    { label: t.export, action: () => setPanelMode('export') },
                    { label: t.themes, action: () => setPanelMode('themes') },
                    { label: t.lock, action: () => void lockVault() },
                  ]
                    .filter((cmd) => cmd.label.toLowerCase().includes(commandQuery.toLowerCase()))
                    .map((cmd) => (
                      <button
                        key={cmd.label}
                        type="button"
                        onClick={() => {
                          cmd.action();
                          setCommandPaletteOpen(false);
                        }}
                        className="pangolin-glass-row rounded-[6px] px-3 py-2 text-left text-[0.85rem] text-[var(--text)]"
                      >
                        {cmd.label}
                      </button>
                    ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

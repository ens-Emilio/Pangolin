use std::collections::HashSet;
use std::io;
use std::time::{Duration, Instant};

use chrono::Utc;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use uuid::Uuid;
use vault_core::advanced::VaultHealthScore;
use vault_core::{
    compute_totp, generate_passphrase, generate_password, parse_otpauth_uri, AuditReport,
    CardData, LoginData, PasswordOptions, SecureNoteData, TotpAlgorithm, TotpConfig, TotpSeedData,
    VaultItem, VaultItemKind, VaultItemPayload, VaultKey,
};

use crate::vault::VaultStore;

const AUTO_LOCK_SECS: u64 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemeKind {
    Black,
    White,
    HighContrast,
}

struct Palette {
    bg: Color,
    surface: Color,
    text: Color,
    muted: Color,
    border: Color,
    focus: Color,
    sel_bg: Color,
    sel_fg: Color,
    danger: Color,
    warn: Color,
    ok: Color,
}

impl ThemeKind {
    fn palette(self) -> Palette {
        match self {
            ThemeKind::Black => Palette {
                bg: Color::Rgb(0, 0, 0),
                surface: Color::Rgb(14, 14, 14),
                text: Color::Rgb(255, 255, 255),
                muted: Color::Rgb(161, 161, 170),
                border: Color::Rgb(56, 56, 62),
                focus: Color::Rgb(255, 255, 255),
                sel_bg: Color::Rgb(255, 255, 255),
                sel_fg: Color::Rgb(0, 0, 0),
                danger: Color::Rgb(239, 68, 68),
                warn: Color::Rgb(245, 158, 11),
                ok: Color::Rgb(16, 185, 129),
            },
            ThemeKind::White => Palette {
                bg: Color::Rgb(255, 255, 255),
                surface: Color::Rgb(248, 248, 248),
                text: Color::Rgb(9, 9, 11),
                muted: Color::Rgb(82, 82, 91),
                border: Color::Rgb(200, 200, 205),
                focus: Color::Rgb(0, 0, 0),
                sel_bg: Color::Rgb(0, 0, 0),
                sel_fg: Color::Rgb(255, 255, 255),
                danger: Color::Rgb(220, 38, 38),
                warn: Color::Rgb(217, 119, 6),
                ok: Color::Rgb(5, 150, 105),
            },
            ThemeKind::HighContrast => Palette {
                bg: Color::Rgb(0, 0, 0),
                surface: Color::Rgb(0, 0, 0),
                text: Color::Rgb(255, 255, 255),
                muted: Color::Rgb(228, 228, 231),
                border: Color::Rgb(255, 255, 255),
                focus: Color::Rgb(255, 255, 0),
                sel_bg: Color::Rgb(255, 255, 255),
                sel_fg: Color::Rgb(0, 0, 0),
                danger: Color::Rgb(255, 77, 77),
                warn: Color::Rgb(255, 214, 0),
                ok: Color::Rgb(0, 255, 136),
            },
        }
    }

    fn label(self) -> &'static str {
        match self {
            ThemeKind::Black => "black",
            ThemeKind::White => "white",
            ThemeKind::HighContrast => "high-contrast",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LockTab {
    Init,
    Unlock,
    Recover,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeFilter {
    All,
    Login,
    Note,
    Card,
    Totp,
}

impl TypeFilter {
    fn next(self) -> Self {
        match self {
            Self::All => Self::Login,
            Self::Login => Self::Note,
            Self::Note => Self::Card,
            Self::Card => Self::Totp,
            Self::Totp => Self::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Login => "login",
            Self::Note => "note",
            Self::Card => "card",
            Self::Totp => "totp",
        }
    }

    fn matches(self, kind: VaultItemKind) -> bool {
        match self {
            Self::All => true,
            Self::Login => kind == VaultItemKind::Login,
            Self::Note => kind == VaultItemKind::SecureNote,
            Self::Card => kind == VaultItemKind::Card,
            Self::Totp => kind == VaultItemKind::TotpSeed,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Modal {
    None,
    Form,
    Generator,
    Audit,
    Export,
    Trash,
    Themes,
    Help,
}

struct FormState {
    editing_id: Option<Uuid>,
    kind: VaultItemKind,
    field_idx: usize,
    title: String,
    username: String,
    password: String,
    url: String,
    totp: String,
    folder: String,
    tags: String,
    notes: String,
    favorite: bool,
}

impl FormState {
    fn new_empty() -> Self {
        Self {
            editing_id: None,
            kind: VaultItemKind::Login,
            field_idx: 0,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            totp: String::new(),
            folder: String::new(),
            tags: String::new(),
            notes: String::new(),
            favorite: false,
        }
    }

    fn from_item(item: &VaultItem) -> Self {
        let mut f = Self::new_empty();
        f.editing_id = Some(item.id);
        f.kind = item.kind();
        f.title = item.title.clone();
        f.folder = item.folder.clone().unwrap_or_default();
        f.tags = item.tags.join(", ");
        f.favorite = item.favorite;
        match &item.payload {
            VaultItemPayload::Login(l) => {
                f.username = l.username.clone();
                f.password = l.password.clone();
                f.url = l.urls.first().cloned().unwrap_or_default();
                f.totp = l.totp_secret.clone().unwrap_or_default();
                f.notes = l.notes.clone().unwrap_or_default();
            }
            VaultItemPayload::SecureNote(n) => {
                f.notes = n.content.clone();
            }
            VaultItemPayload::Card(c) => {
                f.username = c.cardholder_name.clone();
                f.password = c.number.clone();
                f.url = format!("{:02}/{}", c.exp_month, c.exp_year);
                f.totp = c.cvv.clone();
                f.notes = c.notes.clone().unwrap_or_default();
            }
            VaultItemPayload::TotpSeed(t) => {
                f.username = t.account_name.clone();
                f.url = t.issuer.clone();
                f.totp = t.secret_base32.clone();
            }
        }
        f
    }

    fn field_count() -> usize {
        8
    }

    fn current_mut(&mut self) -> &mut String {
        match self.field_idx {
            0 => &mut self.title,
            1 => &mut self.username,
            2 => &mut self.password,
            3 => &mut self.url,
            4 => &mut self.totp,
            5 => &mut self.folder,
            6 => &mut self.tags,
            _ => &mut self.notes,
        }
    }
}

struct GenState {
    passphrase_mode: bool,
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
    value: String,
    history: Vec<String>,
}

impl GenState {
    fn new() -> Self {
        let mut s = Self {
            passphrase_mode: false,
            length: 24,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            value: String::new(),
            history: Vec::new(),
        };
        s.regenerate();
        s
    }

    fn regenerate(&mut self) {
        let next = if self.passphrase_mode {
            let words = (self.length / 4).clamp(4, 12);
            generate_passphrase(words, "-").unwrap_or_else(|_| "error".into())
        } else {
            let opts = PasswordOptions {
                length: self.length,
                uppercase: self.upper,
                lowercase: self.lower,
                digits: self.digits,
                symbols: self.symbols,
                exclude_ambiguous: true,
            };
            generate_password(&opts).unwrap_or_else(|_| "error".into())
        };
        if !self.value.is_empty() {
            self.history.insert(0, self.value.clone());
            self.history.truncate(5);
        }
        self.value = next;
    }
}

struct App {
    store: VaultStore,
    vault_key: Option<VaultKey>,
    theme: ThemeKind,
    lock_tab: LockTab,
    lock_field: usize,
    input_pw: String,
    input_pw2: String,
    input_rk: String,
    created_rk: Option<String>,
    items: Vec<VaultItem>,
    trash: Vec<VaultItem>,
    list_state: ListState,
    trash_state: ListState,
    search: String,
    searching: bool,
    type_filter: TypeFilter,
    fav_only: bool,
    revealed: HashSet<Uuid>,
    modal: Modal,
    form: FormState,
    gen: GenState,
    audit_cache: Option<(AuditReport, VaultHealthScore)>,
    last_deleted: Option<Uuid>,
    last_activity: Instant,
    toast: Option<(String, Instant)>,
    should_quit: bool,
}

impl App {
    fn new(store: VaultStore) -> Self {
        let initialized = store.status().initialized;
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        let mut trash_state = ListState::default();
        trash_state.select(Some(0));
        Self {
            store,
            vault_key: None,
            theme: ThemeKind::Black,
            lock_tab: if initialized { LockTab::Unlock } else { LockTab::Init },
            lock_field: 0,
            input_pw: String::new(),
            input_pw2: String::new(),
            input_rk: String::new(),
            created_rk: None,
            items: Vec::new(),
            trash: Vec::new(),
            list_state,
            trash_state,
            search: String::new(),
            searching: false,
            type_filter: TypeFilter::All,
            fav_only: false,
            revealed: HashSet::new(),
            modal: Modal::None,
            form: FormState::new_empty(),
            gen: GenState::new(),
            audit_cache: None,
            last_deleted: None,
            last_activity: Instant::now(),
            toast: None,
            should_quit: false,
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn reload_items(&mut self) {
        if let Some(vk) = &self.vault_key {
            self.items = self.store.list_items(vk, false).unwrap_or_default();
            self.trash = self.store.list_items(vk, true).unwrap_or_default();
            self.audit_cache = self.store.audit(vk).ok();
            let filtered_len = self.filtered_items().len();
            if filtered_len == 0 {
                self.list_state.select(None);
            } else {
                let idx = self.list_state.selected().unwrap_or(0).min(filtered_len - 1);
                self.list_state.select(Some(idx));
            }
            if self.trash.is_empty() {
                self.trash_state.select(None);
            } else {
                let idx = self.trash_state.selected().unwrap_or(0).min(self.trash.len() - 1);
                self.trash_state.select(Some(idx));
            }
        }
    }

    fn filtered_items(&self) -> Vec<&VaultItem> {
        let q = self.search.to_lowercase();
        self.items
            .iter()
            .filter(|i| self.type_filter.matches(i.kind()))
            .filter(|i| !self.fav_only || i.favorite)
            .filter(|i| {
                if q.is_empty() {
                    return true;
                }
                i.title.to_lowercase().contains(&q)
                    || i.tags.iter().any(|t| t.to_lowercase().contains(&q))
                    || i.urls().iter().any(|u| u.to_lowercase().contains(&q))
                    || matches!(&i.payload, VaultItemPayload::Login(l) if l.username.to_lowercase().contains(&q))
            })
            .collect()
    }

    fn selected_item(&self) -> Option<VaultItem> {
        let idx = self.list_state.selected()?;
        self.filtered_items().get(idx).cloned().cloned()
    }

    fn lock_now(&mut self) {
        self.vault_key = None;
        self.items.clear();
        self.trash.clear();
        self.revealed.clear();
        self.audit_cache = None;
        self.modal = Modal::None;
        self.searching = false;
        self.input_pw.clear();
        self.input_pw2.clear();
        self.input_rk.clear();
        self.lock_tab = LockTab::Unlock;
        self.lock_field = 0;
        self.set_toast("Cofre bloqueado");
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        self.last_activity = Instant::now();

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if self.vault_key.is_none() || self.created_rk.is_some() {
            self.handle_lock_key(key);
            return;
        }

        if self.modal != Modal::None {
            self.handle_modal_key(key);
            return;
        }

        if self.searching {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.searching = false,
                KeyCode::Backspace => {
                    self.search.pop();
                    self.list_state.select(Some(0));
                }
                KeyCode::Char(c) => {
                    self.search.push(c);
                    self.list_state.select(Some(0));
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('/') => self.searching = true,
            KeyCode::Char('j') | KeyCode::Down => {
                let len = self.filtered_items().len();
                if len > 0 {
                    let next = (self.list_state.selected().unwrap_or(0) + 1) % len;
                    self.list_state.select(Some(next));
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                let len = self.filtered_items().len();
                if len > 0 {
                    let cur = self.list_state.selected().unwrap_or(0);
                    let prev = if cur == 0 { len - 1 } else { cur - 1 };
                    self.list_state.select(Some(prev));
                }
            }
            KeyCode::Char('f') => {
                self.type_filter = self.type_filter.next();
                self.list_state.select(Some(0));
            }
            KeyCode::Char('*') => {
                self.fav_only = !self.fav_only;
                self.list_state.select(Some(0));
            }
            KeyCode::Char('r') => {
                if let Some(item) = self.selected_item() {
                    if !self.revealed.remove(&item.id) {
                        self.revealed.insert(item.id);
                    }
                }
            }
            KeyCode::Char('n') => {
                self.form = FormState::new_empty();
                self.modal = Modal::Form;
            }
            KeyCode::Char('e') => {
                if let Some(item) = self.selected_item() {
                    self.form = FormState::from_item(&item);
                    self.modal = Modal::Form;
                }
            }
            KeyCode::Char('d') => {
                if let (Some(item), Some(vk)) = (self.selected_item(), self.vault_key.clone()) {
                    if self.store.set_item_deleted(&vk, item.id, true).is_ok() {
                        self.last_deleted = Some(item.id);
                        self.reload_items();
                        self.set_toast(format!("'{}' movido para lixeira ([u] desfazer)", item.title));
                    }
                }
            }
            KeyCode::Char('u') => {
                if let (Some(id), Some(vk)) = (self.last_deleted.take(), self.vault_key.clone()) {
                    if self.store.set_item_deleted(&vk, id, false).is_ok() {
                        self.reload_items();
                        self.set_toast("Item restaurado");
                    }
                }
            }
            KeyCode::Char('v') => self.modal = Modal::Trash,
            KeyCode::Char('g') => self.modal = Modal::Generator,
            KeyCode::Char('a') => self.modal = Modal::Audit,
            KeyCode::Char('x') => self.modal = Modal::Export,
            KeyCode::Char('t') => self.modal = Modal::Themes,
            KeyCode::Char('?') => self.modal = Modal::Help,
            KeyCode::Char('l') => self.lock_now(),
            KeyCode::Esc => {
                if !self.search.is_empty() {
                    self.search.clear();
                    self.list_state.select(Some(0));
                }
            }
            _ => {}
        }
    }

    fn handle_lock_key(&mut self, key: KeyEvent) {
        if self.created_rk.is_some() {
            if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
                self.created_rk = None;
                self.reload_items();
                self.set_toast("Cofre criado e desbloqueado");
            }
            return;
        }

        match key.code {
            KeyCode::Esc => self.should_quit = true,
            KeyCode::F(1) => {
                self.lock_tab = LockTab::Init;
                self.lock_field = 0;
            }
            KeyCode::F(2) => {
                self.lock_tab = LockTab::Unlock;
                self.lock_field = 0;
            }
            KeyCode::F(3) => {
                self.lock_tab = LockTab::Recover;
                self.lock_field = 0;
            }
            KeyCode::Tab | KeyCode::Down => {
                let max = match self.lock_tab {
                    LockTab::Init | LockTab::Recover => 2,
                    LockTab::Unlock => 1,
                };
                self.lock_field = (self.lock_field + 1) % max;
            }
            KeyCode::BackTab | KeyCode::Up => {
                let max = match self.lock_tab {
                    LockTab::Init | LockTab::Recover => 2,
                    LockTab::Unlock => 1,
                };
                self.lock_field = if self.lock_field == 0 {
                    max - 1
                } else {
                    self.lock_field - 1
                };
            }
            KeyCode::Backspace => match (self.lock_tab, self.lock_field) {
                (LockTab::Init, 0) | (LockTab::Unlock, _) => {
                    self.input_pw.pop();
                }
                (LockTab::Init, 1) => {
                    self.input_pw2.pop();
                }
                (LockTab::Recover, 0) => {
                    self.input_rk.pop();
                }
                (LockTab::Recover, 1) => {
                    self.input_pw.pop();
                }
                _ => {}
            },
            KeyCode::Enter => match self.lock_tab {
                LockTab::Init => {
                    if self.lock_field == 0 && self.input_pw2.is_empty() {
                        self.lock_field = 1;
                        return;
                    }
                    if self.input_pw.len() < 8 {
                        self.set_toast("Senha mestra precisa ter ao menos 8 caracteres");
                        return;
                    }
                    if self.input_pw != self.input_pw2 {
                        self.set_toast("As senhas não conferem");
                        return;
                    }
                    let pw = std::mem::take(&mut self.input_pw);
                    self.input_pw2.clear();
                    match self.store.init(pw.clone()) {
                        Ok(res) => {
                            if let Ok(vk) = self.store.unlock(pw) {
                                self.vault_key = Some(vk);
                                self.created_rk = Some(res.recovery_key);
                            }
                        }
                        Err(e) => self.set_toast(format!("Erro: {e}")),
                    }
                }
                LockTab::Unlock => {
                    let pw = std::mem::take(&mut self.input_pw);
                    match self.store.unlock(pw) {
                        Ok(vk) => {
                            self.vault_key = Some(vk);
                            self.reload_items();
                            self.set_toast("Cofre desbloqueado · auto-lock 05:00");
                        }
                        Err(e) => self.set_toast(format!("Erro: {e}")),
                    }
                }
                LockTab::Recover => {
                    if self.lock_field == 0 && self.input_pw.is_empty() {
                        self.lock_field = 1;
                        return;
                    }
                    let rk = std::mem::take(&mut self.input_rk);
                    let pw = std::mem::take(&mut self.input_pw);
                    match self.store.recover(rk, pw.clone()) {
                        Ok(()) => {
                            if let Ok(vk) = self.store.unlock(pw) {
                                self.vault_key = Some(vk);
                                self.reload_items();
                                self.set_toast("Cofre recuperado e desbloqueado");
                            }
                        }
                        Err(e) => self.set_toast(format!("Erro: {e}")),
                    }
                }
            },
            KeyCode::Char(c) => match (self.lock_tab, self.lock_field) {
                (LockTab::Init, 0) | (LockTab::Unlock, _) => self.input_pw.push(c),
                (LockTab::Init, 1) => self.input_pw2.push(c),
                (LockTab::Recover, 0) => self.input_rk.push(c),
                (LockTab::Recover, 1) => self.input_pw.push(c),
                _ => {}
            },
            _ => {}
        }
    }

    fn handle_modal_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            self.modal = Modal::None;
            return;
        }
        match self.modal {
            Modal::Themes => match key.code {
                KeyCode::Char('1') => {
                    self.theme = ThemeKind::Black;
                    self.set_toast("Tema: black");
                }
                KeyCode::Char('2') => {
                    self.theme = ThemeKind::White;
                    self.set_toast("Tema: white");
                }
                KeyCode::Char('3') => {
                    self.theme = ThemeKind::HighContrast;
                    self.set_toast("Tema: high-contrast");
                }
                _ => {}
            },
            Modal::Generator => match key.code {
                KeyCode::Char(' ') => self.gen.regenerate(),
                KeyCode::Char('m') => {
                    self.gen.passphrase_mode = !self.gen.passphrase_mode;
                    self.gen.regenerate();
                }
                KeyCode::Char('+') | KeyCode::Char('=') => {
                    self.gen.length = (self.gen.length + 2).min(64);
                    self.gen.regenerate();
                }
                KeyCode::Char('-') => {
                    self.gen.length = self.gen.length.saturating_sub(2).max(8);
                    self.gen.regenerate();
                }
                KeyCode::Char('s') => {
                    self.gen.symbols = !self.gen.symbols;
                    self.gen.regenerate();
                }
                KeyCode::Char('u') => {
                    self.form.password = self.gen.value.clone();
                    self.modal = Modal::Form;
                    self.set_toast("Senha inserida no formulário");
                }
                _ => {}
            },
            Modal::Export => match key.code {
                KeyCode::Char('1') => match self.store.export_encrypted() {
                    Ok(bundle) => {
                        let dst = self.store.path.with_extension("export.json");
                        if let Ok(json) = serde_json::to_string_pretty(&bundle) {
                            let _ = std::fs::write(&dst, json);
                            self.set_toast(format!("Exportado: {}", dst.display()));
                        }
                    }
                    Err(e) => self.set_toast(format!("Erro: {e}")),
                },
                KeyCode::Char('2') => {
                    if let Some(vk) = &self.vault_key {
                        match self.store.export_csv(vk) {
                            Ok(csv) => {
                                let dst = self.store.path.with_extension("csv");
                                let _ = std::fs::write(&dst, csv);
                                self.set_toast(format!("CSV salvo: {}", dst.display()));
                            }
                            Err(e) => self.set_toast(format!("Erro: {e}")),
                        }
                    }
                }
                KeyCode::Char('3') => match self.store.create_rotated_backup(5) {
                    Ok(p) => self.set_toast(format!("Backup criado: {}", p.display())),
                    Err(e) => self.set_toast(format!("Erro: {e}")),
                },
                _ => {}
            },
            Modal::Trash => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    if !self.trash.is_empty() {
                        let next = (self.trash_state.selected().unwrap_or(0) + 1) % self.trash.len();
                        self.trash_state.select(Some(next));
                    }
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    if !self.trash.is_empty() {
                        let cur = self.trash_state.selected().unwrap_or(0);
                        let prev = if cur == 0 { self.trash.len() - 1 } else { cur - 1 };
                        self.trash_state.select(Some(prev));
                    }
                }
                KeyCode::Enter | KeyCode::Char('r') => {
                    if let (Some(idx), Some(vk)) =
                        (self.trash_state.selected(), self.vault_key.clone())
                    {
                        if let Some(item) = self.trash.get(idx).cloned() {
                            if self.store.set_item_deleted(&vk, item.id, false).is_ok() {
                                self.reload_items();
                                self.set_toast(format!("'{}' restaurado", item.title));
                            }
                        }
                    }
                }
                KeyCode::Char('E') => {
                    if let Ok(n) = self.store.empty_trash() {
                        self.reload_items();
                        self.set_toast(format!("Lixeira esvaziada ({n} removidos)"));
                    }
                }
                _ => {}
            },
            Modal::Form => match key.code {
                KeyCode::Tab | KeyCode::Down => {
                    self.form.field_idx = (self.form.field_idx + 1) % FormState::field_count();
                }
                KeyCode::BackTab | KeyCode::Up => {
                    self.form.field_idx = if self.form.field_idx == 0 {
                        FormState::field_count() - 1
                    } else {
                        self.form.field_idx - 1
                    };
                }
                KeyCode::F(2) => {
                    self.form.kind = match self.form.kind {
                        VaultItemKind::Login => VaultItemKind::SecureNote,
                        VaultItemKind::SecureNote => VaultItemKind::Card,
                        VaultItemKind::Card => VaultItemKind::TotpSeed,
                        VaultItemKind::TotpSeed => VaultItemKind::Login,
                    };
                }
                KeyCode::F(3) => {
                    self.form.favorite = !self.form.favorite;
                }
                KeyCode::F(4) => {
                    if let Ok(pw) = generate_password(&PasswordOptions::default()) {
                        self.form.password = pw;
                    }
                }
                KeyCode::Backspace => {
                    self.form.current_mut().pop();
                }
                KeyCode::Enter => self.save_form(),
                KeyCode::Char(c) => {
                    self.form.current_mut().push(c);
                }
                _ => {}
            },
            Modal::Audit | Modal::Help | Modal::None => {}
        }
    }

    fn save_form(&mut self) {
        let Some(vk) = self.vault_key.clone() else {
            return;
        };
        let title = if self.form.title.trim().is_empty() {
            "Sem título".to_string()
        } else {
            self.form.title.trim().to_string()
        };
        let folder = if self.form.folder.trim().is_empty() {
            None
        } else {
            Some(self.form.folder.trim().to_string())
        };
        let tags: Vec<String> = self
            .form
            .tags
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if let Some(id) = self.form.editing_id {
            let f_user = self.form.username.clone();
            let f_pass = self.form.password.clone();
            let f_url = self.form.url.clone();
            let f_totp = self.form.totp.clone();
            let f_notes = self.form.notes.clone();
            let f_fav = self.form.favorite;
            let res = self.store.update_item(&vk, id, |item| {
                item.title = title;
                item.folder = folder;
                item.tags = tags;
                item.favorite = f_fav;
                match &mut item.payload {
                    VaultItemPayload::Login(l) => {
                        l.username = f_user;
                        l.password = f_pass;
                        l.urls = if f_url.is_empty() { vec![] } else { vec![f_url] };
                        l.totp_secret = if f_totp.is_empty() { None } else { Some(f_totp) };
                        l.notes = if f_notes.is_empty() { None } else { Some(f_notes) };
                    }
                    VaultItemPayload::SecureNote(n) => n.content = f_notes,
                    VaultItemPayload::Card(c) => {
                        c.cardholder_name = f_user;
                        c.number = f_pass;
                        c.cvv = f_totp;
                        c.notes = if f_notes.is_empty() { None } else { Some(f_notes) };
                    }
                    VaultItemPayload::TotpSeed(t) => {
                        t.account_name = f_user;
                        t.issuer = f_url;
                        t.secret_base32 = f_totp;
                    }
                }
            });
            match res {
                Ok(_) => {
                    self.modal = Modal::None;
                    self.reload_items();
                    self.set_toast("Item atualizado");
                }
                Err(e) => self.set_toast(format!("Erro: {e}")),
            }
        } else {
            let now = Utc::now();
            let payload = match self.form.kind {
                VaultItemKind::Login => VaultItemPayload::Login(LoginData {
                    username: self.form.username.clone(),
                    password: self.form.password.clone(),
                    urls: if self.form.url.is_empty() {
                        vec![]
                    } else {
                        vec![self.form.url.clone()]
                    },
                    totp_secret: if self.form.totp.is_empty() {
                        None
                    } else {
                        Some(self.form.totp.clone())
                    },
                    notes: if self.form.notes.is_empty() {
                        None
                    } else {
                        Some(self.form.notes.clone())
                    },
                }),
                VaultItemKind::SecureNote => VaultItemPayload::SecureNote(SecureNoteData {
                    content: self.form.notes.clone(),
                }),
                VaultItemKind::Card => VaultItemPayload::Card(CardData {
                    cardholder_name: self.form.username.clone(),
                    number: self.form.password.clone(),
                    exp_month: 12,
                    exp_year: 2030,
                    cvv: self.form.totp.clone(),
                    notes: if self.form.notes.is_empty() {
                        None
                    } else {
                        Some(self.form.notes.clone())
                    },
                }),
                VaultItemKind::TotpSeed => VaultItemPayload::TotpSeed(TotpSeedData {
                    issuer: self.form.url.clone(),
                    account_name: self.form.username.clone(),
                    secret_base32: self.form.totp.clone(),
                    digits: 6,
                    period: 30,
                }),
            };
            let item = VaultItem {
                id: Uuid::new_v4(),
                title,
                folder,
                tags,
                favorite: self.form.favorite,
                payload,
                custom_fields: None,
                password_history: Vec::new(),
                created_at: now,
                updated_at: now,
                revision: 1,
                deleted: false,
            };
            match self.store.add_item(&vk, item) {
                Ok(_) => {
                    self.modal = Modal::None;
                    self.reload_items();
                    self.set_toast("Item criado");
                }
                Err(e) => self.set_toast(format!("Erro: {e}")),
            }
        }
    }
}

pub fn run_tui(store: VaultStore) -> Result<(), String> {
    enable_raw_mode().map_err(|e| e.to_string())?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|e| e.to_string())?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| e.to_string())?;

    let mut app = App::new(store);
    let res = run_loop(&mut terminal, &mut app);

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> Result<(), String> {
    while !app.should_quit {
        if app.vault_key.is_some()
            && app.last_activity.elapsed() >= Duration::from_secs(AUTO_LOCK_SECS)
        {
            app.lock_now();
        }
        if let Some((_, ts)) = &app.toast {
            if ts.elapsed() >= Duration::from_secs(4) {
                app.toast = None;
            }
        }

        terminal.draw(|f| draw_ui(f, app)).map_err(|e| e.to_string())?;

        if event::poll(Duration::from_millis(250)).map_err(|e| e.to_string())? {
            if let Event::Key(key) = event::read().map_err(|e| e.to_string())? {
                app.handle_key(key);
            }
        }
    }
    Ok(())
}

fn draw_ui(f: &mut Frame, app: &mut App) {
    let p = app.theme.palette();
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(p.bg).fg(p.text)), area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(0), Constraint::Length(1)])
        .split(area);

    // Top chrome bar
    let state_span = if app.vault_key.is_some() {
        Span::styled("● DESBLOQUEADO", Style::default().fg(p.ok).add_modifier(Modifier::BOLD))
    } else {
        Span::styled("● BLOQUEADO", Style::default().fg(p.warn).add_modifier(Modifier::BOLD))
    };
    let chrome = Line::from(vec![
        Span::styled(" ◆ PANGOLIN ", Style::default().fg(p.text).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!("{}  ", app.store.path.display()),
            Style::default().fg(p.muted),
        ),
        state_span,
        Span::styled(
            format!("  v{} ", env!("CARGO_PKG_VERSION")),
            Style::default().fg(p.muted),
        ),
    ]);
    f.render_widget(
        Paragraph::new(chrome).style(Style::default().bg(p.surface)),
        chunks[0],
    );

    if app.vault_key.is_none() || app.created_rk.is_some() {
        draw_lock(f, app, chunks[1], &p);
        let foot = Paragraph::new(
            " [Enter] confirmar · [Tab] campo · [F1] Criar · [F2] Desbloquear · [F3] Recuperar · [Esc] sair ",
        )
        .style(Style::default().fg(p.muted).bg(p.surface));
        f.render_widget(foot, chunks[2]);
    } else {
        draw_workspace(f, app, chunks[1], &p);
        let score = app
            .audit_cache
            .as_ref()
            .map(|(_, h)| format!("{}/100", h.score))
            .unwrap_or_else(|| "—".into());
        let rem = AUTO_LOCK_SECS.saturating_sub(app.last_activity.elapsed().as_secs());
        let foot = Paragraph::new(format!(
            " [n] Novo  [e] Editar  [d] Apagar  [r] Ver senha  [g] Gerar senha  [a] Saúde  [x] Backup  [v] Lixeira  [t] Tema  [?] Ajuda  [l] Trancar  [q] Sair | Saúde {score} | {:02}:{:02}",
            rem / 60,
            rem % 60
        ))
        .style(Style::default().fg(p.muted).bg(p.surface));
        f.render_widget(foot, chunks[2]);

        if app.modal != Modal::None {
            draw_modal(f, app, area, &p);
        }
    }

    if let Some((msg, _)) = &app.toast {
        let w = (msg.len() as u16 + 4).min(area.width.saturating_sub(2));
        let toast_area = Rect::new(
            area.width.saturating_sub(w + 1),
            area.height.saturating_sub(3),
            w,
            1,
        );
        f.render_widget(Clear, toast_area);
        f.render_widget(
            Paragraph::new(format!(" {msg} "))
                .style(Style::default().bg(p.sel_bg).fg(p.sel_fg).add_modifier(Modifier::BOLD)),
            toast_area,
        );
    }
}

fn draw_lock(f: &mut Frame, app: &App, area: Rect, p: &Palette) {
    let box_area = centered_rect(60, 65, area);
    let block = Block::default()
        .title(" ◆ PANGOLIN · COFRE LOCAL ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(p.border))
        .style(Style::default().bg(p.surface));
    let inner = block.inner(box_area);
    f.render_widget(block, box_area);

    if let Some(rk) = &app.created_rk {
        let lines = vec![
            Line::from(Span::styled(
                "COFRE CRIADO COM SUCESSO",
                Style::default().fg(p.ok).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Chave de Recuperação (anote em local seguro — única forma de recuperar se esquecer a senha):",
                Style::default().fg(p.muted),
            )),
            Line::from(""),
            Line::from(Span::styled(
                format!("  {rk}"),
                Style::default().fg(p.ok).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Pressione [Enter] para entrar no cofre.",
                Style::default().fg(p.text),
            )),
        ];
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
        return;
    }

    let tab_style = |active: bool| {
        if active {
            Style::default().bg(p.sel_bg).fg(p.sel_fg).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(p.muted)
        }
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled(" [F1] Criar ", tab_style(app.lock_tab == LockTab::Init)),
            Span::raw(" "),
            Span::styled(" [F2] Desbloquear ", tab_style(app.lock_tab == LockTab::Unlock)),
            Span::raw(" "),
            Span::styled(" [F3] Recuperar ", tab_style(app.lock_tab == LockTab::Recover)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Seus dados ficam criptografados e salvos apenas no seu computador.",
            Style::default().fg(p.muted),
        )),
        Line::from(""),
    ];

    let mask = |s: &str, active: bool| {
        let dots = "•".repeat(s.chars().count());
        if active { format!("{dots}▌") } else { dots }
    };
    match app.lock_tab {
        LockTab::Init => {
            lines.push(Line::from(Span::styled(
                if app.lock_field == 0 { "> Senha mestra:" } else { "  Senha mestra:" },
                Style::default().fg(if app.lock_field == 0 { p.focus } else { p.muted }),
            )));
            lines.push(Line::from(format!("  {}", mask(&app.input_pw, app.lock_field == 0))));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                if app.lock_field == 1 { "> Confirmar senha:" } else { "  Confirmar senha:" },
                Style::default().fg(if app.lock_field == 1 { p.focus } else { p.muted }),
            )));
            lines.push(Line::from(format!("  {}", mask(&app.input_pw2, app.lock_field == 1))));
        }
        LockTab::Unlock => {
            lines.push(Line::from(Span::styled(
                "> Senha mestra:",
                Style::default().fg(p.focus),
            )));
            lines.push(Line::from(format!("  {}", mask(&app.input_pw, true))));
        }
        LockTab::Recover => {
            lines.push(Line::from(Span::styled(
                if app.lock_field == 0 { "> Chave de Recuperação:" } else { "  Chave de Recuperação:" },
                Style::default().fg(if app.lock_field == 0 { p.focus } else { p.muted }),
            )));
            let rk_cur = if app.lock_field == 0 { "▌" } else { "" };
            lines.push(Line::from(format!("  {}{}", app.input_rk, rk_cur)));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                if app.lock_field == 1 { "> Nova senha mestra:" } else { "  Nova senha mestra:" },
                Style::default().fg(if app.lock_field == 1 { p.focus } else { p.muted }),
            )));
            lines.push(Line::from(format!("  {}", mask(&app.input_pw, app.lock_field == 1))));
        }
    }

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_workspace(f: &mut Frame, app: &mut App, area: Rect, p: &Palette) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0)])
        .split(area);

    // Search + Filter bar
    let search_title = if app.searching {
        " / busca (digitando — Esc/Enter sai) "
    } else {
        " / busca · [f] tipo · [*] favoritos "
    };
    let search_line = Line::from(vec![
        Span::styled(
            if app.search.is_empty() {
                "digite / para buscar...".to_string()
            } else {
                app.search.clone()
            },
            Style::default().fg(if app.search.is_empty() { p.muted } else { p.text }),
        ),
        Span::raw("   │  tipo: "),
        Span::styled(
            format!(" {} ", app.type_filter.label()),
            Style::default().bg(p.sel_bg).fg(p.sel_fg),
        ),
        Span::raw("  "),
        Span::styled(
            if app.fav_only { " ★ favoritos " } else { " ☆ todos " },
            Style::default().fg(if app.fav_only { p.warn } else { p.muted }),
        ),
    ]);
    let search_block = Block::default()
        .title(search_title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if app.searching { p.focus } else { p.border }));
    f.render_widget(Paragraph::new(search_line).block(search_block), rows[0]);

    // 2-column split: list (42%) | details (58%)
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(rows[1]);

    let filtered = app.filtered_items();
    let count = filtered.len();
    let now = Utc::now().timestamp() as u64;
    let list_items: Vec<ListItem> = filtered
        .iter()
        .map(|item| {
            let icon = match item.kind() {
                VaultItemKind::Login => "◆",
                VaultItemKind::SecureNote => "▤",
                VaultItemKind::Card => "▣",
                VaultItemKind::TotpSeed => "◷",
            };
            let star = if item.favorite { " ★" } else { "" };
            let totp_str = item_totp_code(item, now)
                .map(|(code, rem)| format!("  [{code} {rem}s]"))
                .unwrap_or_default();
            ListItem::new(format!("{icon} {}{star}{totp_str}", item.title))
        })
        .collect();

    let list_widget = List::new(list_items)
        .block(
            Block::default()
                .title(format!(" itens · {count} "))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(p.border))
                .style(Style::default().bg(p.surface)),
        )
        .highlight_style(
            Style::default()
                .bg(p.sel_bg)
                .fg(p.sel_fg)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(list_widget, cols[0], &mut app.list_state);

    // Detail panel
    let detail_block = Block::default()
        .title(" detalhes ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(p.border))
        .style(Style::default().bg(p.surface));
    let detail_inner = detail_block.inner(cols[1]);
    f.render_widget(detail_block, cols[1]);

    if let Some(item) = app.selected_item() {
        let reveal = app.revealed.contains(&item.id);
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    item.title.clone(),
                    Style::default().fg(p.text).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  [{:?}]", item.kind()),
                    Style::default().fg(p.muted),
                ),
            ]),
            Line::from(Span::styled(
                format!(
                    "Pasta: {} · Favorito: {} · Rev: {}",
                    item.folder.as_deref().unwrap_or("—"),
                    if item.favorite { "★" } else { "não" },
                    item.revision
                ),
                Style::default().fg(p.muted),
            )),
            Line::from(""),
        ];

        match &item.payload {
            VaultItemPayload::Login(l) => {
                lines.push(Line::from(format!("Usuário:  {}", l.username)));
                lines.push(Line::from(format!(
                    "Senha:    {}",
                    if reveal {
                        l.password.as_str()
                    } else {
                        "••••••••••••••••"
                    }
                )));
                if !l.urls.is_empty() {
                    lines.push(Line::from(format!("URLs:     {}", l.urls.join(", "))));
                }
                if let Some(n) = &l.notes {
                    lines.push(Line::from(format!("Notas:    {n}")));
                }
            }
            VaultItemPayload::SecureNote(n) => {
                lines.push(Line::from("Conteúdo:"));
                lines.push(Line::from(if reveal {
                    n.content.clone()
                } else {
                    "•••••••••••••••• (pressione [r] para revelar)".into()
                }));
            }
            VaultItemPayload::Card(c) => {
                lines.push(Line::from(format!("Titular:  {}", c.cardholder_name)));
                lines.push(Line::from(format!(
                    "Número:   {}",
                    if reveal { c.number.as_str() } else { "•••• •••• •••• ••••" }
                )));
                lines.push(Line::from(format!(
                    "Validade: {:02}/{} · CVV: {}",
                    c.exp_month,
                    c.exp_year,
                    if reveal { c.cvv.as_str() } else { "•••" }
                )));
            }
            VaultItemPayload::TotpSeed(t) => {
                lines.push(Line::from(format!("Emissor:  {}", t.issuer)));
                lines.push(Line::from(format!("Conta:    {}", t.account_name)));
            }
        }

        if let Some((code, rem)) = item_totp_code(&item, now) {
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("TOTP:     ", Style::default().fg(p.muted)),
                Span::styled(
                    code,
                    Style::default()
                        .fg(if rem < 8 { p.warn } else { p.ok })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("  ({rem}s)"), Style::default().fg(p.muted)),
            ]));
        }

        if !item.tags.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("Tags:     #{}", item.tags.join(" #")),
                Style::default().fg(p.muted),
            )));
        }
        if !item.password_history.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("Histórico: {} senha(s) anterior(es)", item.password_history.len()),
                Style::default().fg(p.muted),
            )));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("ID: {}", item.id),
            Style::default().fg(p.muted),
        )));

        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), detail_inner);
    } else {
        f.render_widget(
            Paragraph::new("Seu cofre está vazio.\n\nPressione [n] para adicionar sua primeira senha, nota ou cartão.\nPressione [?] a qualquer momento para ver a ajuda.")
                .style(Style::default().fg(p.muted))
                .wrap(Wrap { trim: false }),
            detail_inner,
        );
    }
}

fn draw_modal(f: &mut Frame, app: &mut App, area: Rect, p: &Palette) {
    let modal_area = centered_rect(70, 72, area);
    f.render_widget(Clear, modal_area);

    let title = match app.modal {
        Modal::Form => {
            if app.form.editing_id.is_some() {
                " Editar item · [Tab/↑↓] campo · [F2] mudar tipo · [F3] favorito · [F4] gerar senha · [Enter] salvar · [Esc] cancelar "
            } else {
                " Novo item · [Tab/↑↓] campo · [F2] mudar tipo · [F3] favorito · [F4] gerar senha · [Enter] salvar · [Esc] cancelar "
            }
        }
        Modal::Generator => " Gerador de Senhas · [Espaço] nova senha · [m] senha/palavras · [+/-] tamanho · [s] símbolos · [u] usar · [Esc] fechar ",
        Modal::Audit => " Saúde das Senhas · [Esc] fechar ",
        Modal::Export => " Backup e Exportação · [1] Backup criptografado · [2] Planilha CSV · [3] Cópia automática · [Esc] fechar ",
        Modal::Trash => " Lixeira · [↑↓] escolher · [Enter/r] restaurar · [E] esvaziar tudo · [Esc] fechar ",
        Modal::Themes => " Aparência · [1] Escuro · [2] Claro · [3] Alto contraste · [Esc] fechar ",
        Modal::Help => " Ajuda · Atalhos do Pangolin · [Esc] fechar ",
        Modal::None => "",
    };

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(p.focus))
        .style(Style::default().bg(p.surface));
    let inner = block.inner(modal_area);
    f.render_widget(block, modal_area);

    match app.modal {
        Modal::Themes => {
            let lines = vec![
                Line::from(format!("Tema atual: {}", app.theme.label())),
                Line::from(""),
                Line::from("  [1] Escuro         (preto puro — padrão)"),
                Line::from("  [2] Claro          (fundo branco)"),
                Line::from("  [3] Alto contraste (máxima legibilidade)"),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
        Modal::Help => {
            let lines = vec![
                Line::from(Span::styled("Navegação", Style::default().fg(p.focus).add_modifier(Modifier::BOLD))),
                Line::from("  ↑ / ↓ ou j / k   Mover pela lista de itens"),
                Line::from("  /                Buscar por nome, usuário, site ou tag"),
                Line::from("  f                Filtrar por tipo (login, nota, cartão, 2FA)"),
                Line::from("  *                Mostrar apenas favoritos"),
                Line::from(""),
                Line::from(Span::styled("Itens do cofre", Style::default().fg(p.focus).add_modifier(Modifier::BOLD))),
                Line::from("  n                Adicionar novo item (login, nota, cartão ou 2FA)"),
                Line::from("  e                Editar o item selecionado"),
                Line::from("  r                Mostrar ou esconder a senha/segredo"),
                Line::from("  d / u            Mover para lixeira / Desfazer exclusão"),
                Line::from("  v                Abrir a lixeira (restaurar ou apagar de vez)"),
                Line::from(""),
                Line::from(Span::styled("Ferramentas e segurança", Style::default().fg(p.focus).add_modifier(Modifier::BOLD))),
                Line::from("  g                Gerador de senhas fortes"),
                Line::from("  a                Verificar saúde das senhas (fracas, repetidas, 2FA)"),
                Line::from("  x                Fazer backup ou exportar seus dados"),
                Line::from("  t                Trocar tema (escuro, claro, alto contraste)"),
                Line::from("  l / q            Trancar o cofre / Sair do programa"),
            ];
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        }
        Modal::Generator => {
            let lines = vec![
                Line::from(Span::styled(
                    app.gen.value.clone(),
                    Style::default().fg(p.ok).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(format!(
                    "Modo: {} · Comprimento: {} · Símbolos: {}",
                    if app.gen.passphrase_mode { "passphrase" } else { "password" },
                    app.gen.length,
                    if app.gen.symbols { "sim" } else { "não" }
                )),
                Line::from(""),
                Line::from(Span::styled("Histórico recente:", Style::default().fg(p.muted))),
            ];
            let mut all = lines;
            for h in &app.gen.history {
                all.push(Line::from(Span::styled(format!("  {h}"), Style::default().fg(p.muted))));
            }
            f.render_widget(Paragraph::new(all).wrap(Wrap { trim: false }), inner);
        }
        Modal::Audit => {
            if let Some((report, health)) = &app.audit_cache {
                let parts = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(3), Constraint::Min(0)])
                    .split(inner);
                let gauge = Gauge::default()
                    .block(Block::default().title(" Vault Health Score ").borders(Borders::ALL))
                    .gauge_style(Style::default().fg(if health.score >= 80 {
                        p.ok
                    } else if health.score >= 55 {
                        p.warn
                    } else {
                        p.danger
                    }))
                    .percent(health.score as u16);
                f.render_widget(gauge, parts[0]);

                let mut lines = vec![
                    Line::from(format!(
                        "Logins: {} · Fracas: {} · Reutilizadas: {} · HTTP: {} · Sem TOTP: {}",
                        health.total_items,
                        health.weak_count,
                        health.reused_count,
                        health.http_only_count,
                        health.missing_totp_count
                    )),
                    Line::from(""),
                ];
                for finding in &report.findings {
                    lines.push(Line::from(format!(
                        "  - [{:?}] {}: {}",
                        finding.strength,
                        finding.title,
                        finding.issues.join(", ")
                    )));
                }
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), parts[1]);
            }
        }
        Modal::Export => {
            let lines = vec![
                Line::from("  [1] Backup criptografado (.export.json) — seguro para guardar ou migrar"),
                Line::from("  [2] Exportar logins em planilha (.csv)  — sem criptografia"),
                Line::from("  [3] Criar cópia de segurança na pasta backups/ (mantém as 5 últimas)"),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
        Modal::Trash => {
            let items: Vec<ListItem> = app
                .trash
                .iter()
                .map(|i| ListItem::new(format!("  {}  [{:?}]", i.title, i.kind())))
                .collect();
            let list = List::new(items).highlight_style(
                Style::default()
                    .bg(p.sel_bg)
                    .fg(p.sel_fg)
                    .add_modifier(Modifier::BOLD),
            );
            f.render_stateful_widget(list, inner, &mut app.trash_state);
        }
        Modal::Form => {
            let kind_label = match app.form.kind {
                VaultItemKind::Login => "Login (site ou app)",
                VaultItemKind::SecureNote => "Nota segura",
                VaultItemKind::Card => "Cartão",
                VaultItemKind::TotpSeed => "Código 2FA (autenticador)",
            };
            let labels: [&str; 8] = match app.form.kind {
                VaultItemKind::Login => [
                    "Nome do serviço",
                    "Usuário ou e-mail",
                    "Senha (F4 gera forte)",
                    "Site (URL)",
                    "Chave 2FA (opcional)",
                    "Pasta (opcional)",
                    "Tags (separadas por vírgula)",
                    "Anotações",
                ],
                VaultItemKind::SecureNote => [
                    "Título da nota",
                    "(não usado em notas)",
                    "(não usado em notas)",
                    "(não usado em notas)",
                    "(não usado em notas)",
                    "Pasta (opcional)",
                    "Tags (separadas por vírgula)",
                    "Texto da nota",
                ],
                VaultItemKind::Card => [
                    "Apelido do cartão",
                    "Nome impresso no cartão",
                    "Número do cartão",
                    "Validade (MM/AAAA)",
                    "Código de segurança (CVV)",
                    "Pasta (opcional)",
                    "Tags (separadas por vírgula)",
                    "Anotações",
                ],
                VaultItemKind::TotpSeed => [
                    "Nome do serviço",
                    "Conta ou e-mail",
                    "(não usado em 2FA)",
                    "Empresa / emissor",
                    "Chave secreta (Base32)",
                    "Pasta (opcional)",
                    "Tags (separadas por vírgula)",
                    "Anotações",
                ],
            };
            let values = [
                &app.form.title,
                &app.form.username,
                &app.form.password,
                &app.form.url,
                &app.form.totp,
                &app.form.folder,
                &app.form.tags,
                &app.form.notes,
            ];
            let mut lines = vec![
                Line::from(format!(
                    "Tipo: {kind_label}  ·  Favorito: {}",
                    if app.form.favorite { "★ sim" } else { "não" }
                )),
                Line::from(""),
            ];
            for (idx, (label, val)) in labels.iter().zip(values.iter()).enumerate() {
                let active = idx == app.form.field_idx;
                let prefix = if active { "> " } else { "  " };
                let cursor = if active { "▌" } else { "" };
                lines.push(Line::from(Span::styled(
                    format!("{prefix}{label}: {val}{cursor}"),
                    Style::default().fg(if active { p.focus } else { p.text }),
                )));
            }
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        }
        Modal::None => {}
    }
}

fn item_totp_code(item: &VaultItem, now: u64) -> Option<(String, u64)> {
    let cfg = match &item.payload {
        VaultItemPayload::Login(l) => {
            let raw = l.totp_secret.as_deref()?;
            if raw.starts_with("otpauth://") {
                parse_otpauth_uri(raw).ok()?
            } else {
                TotpConfig {
                    secret_base32: raw.to_string(),
                    digits: 6,
                    period: 30,
                    algorithm: TotpAlgorithm::Sha1,
                }
            }
        }
        VaultItemPayload::TotpSeed(t) => TotpConfig {
            secret_base32: t.secret_base32.clone(),
            digits: t.digits,
            period: t.period,
            algorithm: TotpAlgorithm::Sha1,
        },
        _ => return None,
    };
    let code = compute_totp(&cfg, now).ok()?;
    let rem = cfg.period - (now % cfg.period);
    Some((code, rem))
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

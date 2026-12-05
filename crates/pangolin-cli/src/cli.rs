use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use vault_core::generator::DEFAULT_PASSPHRASE_WORDS;
use vault_core::VaultItemKind;

#[derive(Parser)]
#[command(
    name = "pangolin",
    version,
    about = "Pangolin CLI — Zero-Knowledge Password Manager (1:1 Vault Compatibility)"
)]
pub(crate) struct Cli {
    /// Path to vault.pangolin.json (defaults to Desktop app data dir or $PANGOLIN_VAULT)
    #[arg(long, global = true)]
    pub(crate) vault: Option<PathBuf>,

    /// Output results as JSON
    #[arg(long, global = true)]
    pub(crate) json: bool,

    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Launch the interactive terminal UI (default when no subcommand is given)
    Tui,
    /// Manage the local encrypted vault lifecycle
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Create, read, update, and delete vault items
    Item {
        #[command(subcommand)]
        action: ItemAction,
    },
    /// Manage soft-deleted items in the trash
    Trash {
        #[command(subcommand)]
        action: TrashAction,
    },
    /// Run security audit and compute vault health score
    Audit,
    /// Generate a strong CSPRNG password
    Gen {
        /// Password length (default: 24)
        #[arg(default_value_t = 24)]
        length: usize,
        /// Exclude uppercase letters
        #[arg(long)]
        no_upper: bool,
        /// Exclude lowercase letters
        #[arg(long)]
        no_lower: bool,
        /// Exclude digits
        #[arg(long)]
        no_digits: bool,
        /// Exclude symbols
        #[arg(long)]
        no_symbols: bool,
        /// Include ambiguous characters (0, O, l, 1, I)
        #[arg(long)]
        include_ambiguous: bool,
    },
    /// Generate a random passphrase
    Passphrase {
        /// Number of words (default: 8)
        #[arg(default_value_t = DEFAULT_PASSPHRASE_WORDS)]
        words: usize,
        /// Word separator
        #[arg(short, long, default_value = "-")]
        separator: String,
    },
    /// Compute current RFC 6238 TOTP code from a secret, otpauth:// URI, or vault item
    Totp {
        /// Base32 secret or otpauth:// URI
        secret: Option<String>,
        /// Fetch TOTP secret from a vault item (by UUID or title)
        #[arg(long)]
        item: Option<String>,
    },
    /// Compute SHA-1 k-anonymity prefix/suffix for Have I Been Pwned checks
    Hibp {
        /// Password to hash locally
        password: String,
    },
    /// Export vault data (encrypted bundle, CSV, Kubernetes Secret, Terraform tfvars)
    Export {
        #[command(subcommand)]
        format: ExportFormat,
    },
    /// Import items into the vault
    Import {
        #[command(subcommand)]
        format: ImportFormat,
    },
    /// Create rotated encrypted backups of the vault file
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Run a command with pangolin://<item>/<field> env secrets injected in memory
    Run {
        /// Optional .env template file containing KEY=pangolin://<item>/<field> lines
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Git credential helper protocol (get|store|erase)
    GitCredential {
        #[arg(default_value = "get")]
        action: String,
    },
    /// Diagnose vault health, file permissions, memory lock, and platform capabilities
    Doctor,
    /// Compare local vault items and Merkle root against an encrypted backup bundle
    Diff {
        /// Path to a VaultExportBundle JSON file
        file: PathBuf,
    },
    /// Generate a scoped read-only CI/CD service token
    ServiceToken {
        /// Scope tag (e.g. prod, staging)
        #[arg(long, default_value = "default")]
        scope: String,
    },
    /// Print SSH agent integration status and vault SSH key readiness
    SshAgent,
    /// Print GPG/Git commit signing integration status
    GpgAgent,
    /// Print shell completion script (bash|zsh|fish)
    Completions { shell: ShellArg },
    /// Legacy alias for `export k8s`
    #[command(hide = true, name = "export-k8s")]
    ExportK8sLegacy {
        #[arg(default_value = "pangolin-secret")]
        name: String,
        #[arg(default_value = "SECRET")]
        key: String,
        #[arg(default_value = "")]
        value: String,
    },
    /// Legacy alias for `export tfvars`
    #[command(hide = true, name = "export-tfvars")]
    ExportTfvarsLegacy {
        #[arg(default_value = "secret")]
        key: String,
        #[arg(default_value = "")]
        value: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ShellArg {
    Bash,
    Zsh,
    Fish,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum KindArg {
    Login,
    Note,
    Card,
    Totp,
}

impl From<KindArg> for VaultItemKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Login => VaultItemKind::Login,
            KindArg::Note => VaultItemKind::SecureNote,
            KindArg::Card => VaultItemKind::Card,
            KindArg::Totp => VaultItemKind::TotpSeed,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum VaultAction {
    /// Show vault initialization status and item counts
    Status,
    /// Initialize a new encrypted vault and display its recovery key
    Init,
    /// Change the master password (re-wraps vault key with new Argon2id salt)
    ChangePassword,
    /// Recover vault access using the recovery key and set a new master password
    Recover {
        /// Formatted recovery key (or set PANGOLIN_RECOVERY_KEY)
        #[arg(long)]
        recovery_key: Option<String>,
    },
    /// Delete the local vault file
    Reset {
        /// Skip confirmation prompt
        #[arg(long)]
        force: bool,
    },
    /// Compute the deterministic SHA-256 Merkle integrity root of the vault
    Merkle,
    /// Calibrate Argon2id parameters on this CPU for a target duration (ms)
    Benchmark {
        #[arg(long, default_value_t = 300)]
        target_ms: u64,
    },
}

#[derive(Subcommand)]
pub(crate) enum ItemAction {
    /// List active vault items
    List {
        #[arg(long)]
        kind: Option<KindArg>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        favorite: bool,
    },
    /// Get a single item by UUID or title
    Get {
        query: String,
        /// Print only a specific field (password, username, totp, content, number, cvv, notes)
        #[arg(long)]
        field: Option<String>,
    },
    /// Add a new item to the vault
    Add {
        #[command(subcommand)]
        kind: AddItemKind,
    },
    /// Update an existing item (by UUID or title)
    Update {
        query: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        content: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        favorite: Option<bool>,
        #[arg(long = "tag")]
        tags: Option<Vec<String>>,
    },
    /// Move an item to the trash (soft delete)
    Delete { query: String },
    /// View or restore previous passwords from an item's encrypted history
    History {
        query: String,
        /// Restore the password at this 1-based history index
        #[arg(long)]
        restore: Option<usize>,
    },
}

#[derive(Subcommand)]
pub(crate) enum AddItemKind {
    /// Add a login item
    Login {
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        /// Password (omit to generate a strong 24-char password automatically)
        #[arg(long)]
        password: Option<String>,
        #[arg(long = "url")]
        urls: Vec<String>,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        favorite: bool,
    },
    /// Add a secure note
    Note {
        #[arg(long)]
        title: String,
        #[arg(long)]
        content: String,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        favorite: bool,
    },
    /// Add a payment card
    Card {
        #[arg(long)]
        title: String,
        #[arg(long)]
        cardholder: String,
        #[arg(long)]
        number: String,
        #[arg(long)]
        exp_month: u8,
        #[arg(long)]
        exp_year: u16,
        #[arg(long)]
        cvv: String,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        favorite: bool,
    },
    /// Add a standalone TOTP seed
    Totp {
        #[arg(long)]
        title: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        account: String,
        #[arg(long)]
        secret: String,
        #[arg(long, default_value_t = 6)]
        digits: u32,
        #[arg(long, default_value_t = 30)]
        period: u64,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        favorite: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum TrashAction {
    /// List items in the trash
    List,
    /// Restore a deleted item from the trash
    Restore { query: String },
    /// Permanently remove all items in the trash
    Empty,
}

#[derive(Subcommand)]
pub(crate) enum ExportFormat {
    /// Export encrypted VaultExportBundle JSON
    Encrypted {
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Export login items as CSV
    Csv {
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Print a Kubernetes Opaque Secret YAML manifest
    K8s {
        #[arg(default_value = "pangolin-secret")]
        name: String,
        #[arg(default_value = "SECRET")]
        key: String,
        #[arg(default_value = "")]
        value: String,
    },
    /// Print a Terraform tfvars JSON object
    Tfvars {
        #[arg(default_value = "secret")]
        key: String,
        #[arg(default_value = "")]
        value: String,
    },
    /// Print a Kubernetes External Secrets Operator (ESO) ExternalSecret manifest
    Eso {
        #[arg(default_value = "pangolin-external-secret")]
        name: String,
        #[arg(default_value = "prod/db")]
        remote_key: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum ImportFormat {
    /// Import logins from a CSV file
    Csv { file: PathBuf },
    /// Decrypt and merge items from an encrypted Pangolin VaultExportBundle JSON
    Encrypted { file: PathBuf },
    /// Import logins and notes from an unencrypted Bitwarden JSON export
    Bitwarden { file: PathBuf },
    /// Import logins from a KeePass 2.x / KeePassXC CSV export
    Keepass { file: PathBuf },
    /// Import logins from a 1Password CSV export
    #[command(name = "1password")]
    OnePassword { file: PathBuf },
}

#[derive(Subcommand)]
pub(crate) enum BackupAction {
    /// Create a rotated encrypted backup in <vault_dir>/backups/
    Create {
        /// Maximum number of backups to retain (default: 5)
        #[arg(long, default_value_t = 5)]
        max: usize,
    },
}

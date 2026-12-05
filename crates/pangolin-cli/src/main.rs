mod cli;
mod helpers;
mod tui;
mod vault;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use chrono::Utc;
use clap::{CommandFactory, Parser};
use clap_complete::{generate, Shell};
use cli::*;
use helpers::*;
use serde_json::json;
use vault::VaultStore;
use vault_core::advanced::hibp_k_anonymity_parts;
use vault_core::{
    compute_totp, generate_passphrase, generate_password, PasswordOptions, TotpAlgorithm, TotpConfig,
    VaultItemKind, VaultItemPayload,
};

fn read_secret(prompt: &str, env_var: &str) -> Result<String, String> {
    if let Ok(val) = env::var(env_var) {
        if !val.is_empty() {
            return Ok(val);
        }
    }
    if io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).map_err(|e| format!("failed to read secret: {e}"))
    } else {
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

fn open_store(vault_arg: Option<PathBuf>) -> Result<VaultStore, String> {
    let path = match vault_arg {
        Some(p) => p,
        None => VaultStore::default_path()?,
    };
    Ok(VaultStore::open(path))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(cli: Cli) -> Result<(), String> {
    let command = match cli.command {
        Some(cmd) => cmd,
        None => Commands::Tui,
    };
    match command {
        Commands::Tui => {
            let store = open_store(cli.vault)?;
            tui::run_tui(store)
        }
        Commands::Vault { action } => {
            let mut store = open_store(cli.vault)?;
            match action {
                VaultAction::Status => {
                    let st = store.status();
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?);
                    } else {
                        println!("Path:         {}", st.path);
                        println!("Initialized:  {}", st.initialized);
                        println!("Recovery key: {}", st.has_recovery_key);
                        println!("Active items: {}", st.item_count);
                        println!("Trash items:  {}", st.trash_count);
                        if let Some(err) = st.storage_error {
                            println!("Storage err:  {err}");
                        }
                    }
                    Ok(())
                }
                VaultAction::Init => {
                    let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                    if pw.is_empty() {
                        return Err("master password cannot be empty".into());
                    }
                    let res = store.init(pw)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?);
                    } else {
                        println!("Vault initialized at {}", res.path);
                        println!("Recovery key (save this securely): {}", res.recovery_key);
                    }
                    Ok(())
                }
                VaultAction::ChangePassword => {
                    let current = read_secret("Current master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                    let new_pw = read_secret("New master password: ", "PANGOLIN_NEW_MASTER_PASSWORD")?;
                    if new_pw.is_empty() {
                        return Err("new master password cannot be empty".into());
                    }
                    store.change_master_password(current, new_pw)?;
                    if cli.json {
                        println!("{}", json!({ "changed": true }));
                    } else {
                        println!("Master password updated.");
                    }
                    Ok(())
                }
                VaultAction::Recover { recovery_key } => {
                    let rk = match recovery_key {
                        Some(k) => k,
                        None => read_secret("Recovery key: ", "PANGOLIN_RECOVERY_KEY")?,
                    };
                    let new_pw = read_secret("New master password: ", "PANGOLIN_NEW_MASTER_PASSWORD")?;
                    if new_pw.is_empty() {
                        return Err("new master password cannot be empty".into());
                    }
                    store.recover(rk, new_pw)?;
                    if cli.json {
                        println!("{}", json!({ "recovered": true }));
                    } else {
                        println!("Vault recovered and master password updated.");
                    }
                    Ok(())
                }
                VaultAction::Reset { force } => {
                    if !force {
                        return Err("pass --force to confirm deleting the local vault file".into());
                    }
                    store.reset()?;
                    if cli.json {
                        println!("{}", json!({ "reset": true }));
                    } else {
                        println!("Vault reset.");
                    }
                    Ok(())
                }
                VaultAction::Merkle => {
                    let bundle = store.export_encrypted()?;
                    let root = vault_core::crypto_v2::compute_vault_merkle_root(&bundle.items);
                    if cli.json {
                        println!("{}", json!({ "merkle_root": root, "items": bundle.items.len() }));
                    } else {
                        println!("{root}");
                    }
                    Ok(())
                }
                VaultAction::Benchmark { target_ms } => {
                    let res = vault_core::crypto_v2::benchmark_argon2id(target_ms as u128)
                        .map_err(|e| e.to_string())?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "Argon2id calibrated: memory={} KiB, iterations={}, parallelism={} ({} ms)",
                            res.params.memory_kib,
                            res.params.iterations,
                            res.params.parallelism,
                            res.elapsed_ms
                        );
                    }
                    Ok(())
                }
            }
        }
        Commands::Item { action } => {
            let mut store = open_store(cli.vault)?;
            let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
            let vk = store.unlock(pw)?;
            match action {
                ItemAction::List {
                    kind,
                    search,
                    tag,
                    favorite,
                } => {
                    let mut items = store.list_items(&vk, false)?;
                    if let Some(k) = kind {
                        let target: VaultItemKind = k.into();
                        items.retain(|i| i.kind() == target);
                    }
                    if let Some(q) = search {
                        let ql = q.to_lowercase();
                        items.retain(|i| {
                            i.title.to_lowercase().contains(&ql)
                                || i.urls().iter().any(|u| u.to_lowercase().contains(&ql))
                        });
                    }
                    if let Some(t) = tag {
                        items.retain(|i| i.tags.iter().any(|x| x.eq_ignore_ascii_case(&t)));
                    }
                    if favorite {
                        items.retain(|i| i.favorite);
                    }
                    if cli.json {
                        let meta: Vec<_> = items.iter().map(|i| i.metadata()).collect();
                        println!("{}", serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?);
                    } else if items.is_empty() {
                        println!("No items found.");
                    } else {
                        for item in &items {
                            let star = if item.favorite { "*" } else { " " };
                            println!(
                                "{} {}  [{:?}]  {}",
                                star,
                                item.id,
                                item.kind(),
                                item.title
                            );
                        }
                    }
                    Ok(())
                }
                ItemAction::Get { query, field } => {
                    let item = store.find_item(&vk, &query, false)?;
                    if let Some(f) = field {
                        let val = extract_field(&item, &f)?;
                        println!("{val}");
                    } else if cli.json {
                        println!("{}", serde_json::to_string_pretty(&item).map_err(|e| e.to_string())?);
                    } else {
                        print_item_human(&item);
                    }
                    Ok(())
                }
                ItemAction::Add { kind } => {
                    let item = build_new_item(kind)?;
                    let saved = store.add_item(&vk, item)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&saved.metadata()).map_err(|e| e.to_string())?);
                    } else {
                        println!("Created {} ({})", saved.title, saved.id);
                    }
                    Ok(())
                }
                ItemAction::Update {
                    query,
                    title,
                    username,
                    password,
                    url,
                    totp,
                    notes,
                    content,
                    folder,
                    favorite,
                    tags,
                } => {
                    let target = store.find_item(&vk, &query, false)?;
                    let updated = store.update_item(&vk, target.id, |item| {
                        if let Some(t) = title {
                            item.title = t;
                        }
                        if let Some(f) = folder {
                            item.folder = if f.is_empty() { None } else { Some(f) };
                        }
                        if let Some(fav) = favorite {
                            item.favorite = fav;
                        }
                        if let Some(ts) = tags {
                            item.tags = ts;
                        }
                        match &mut item.payload {
                            VaultItemPayload::Login(l) => {
                                if let Some(u) = username {
                                    l.username = u;
                                }
                                if let Some(p) = password {
                                    l.password = p;
                                }
                                if let Some(u) = url {
                                    l.urls = vec![u];
                                }
                                if let Some(t) = totp {
                                    l.totp_secret = if t.is_empty() { None } else { Some(t) };
                                }
                                if let Some(n) = notes {
                                    l.notes = if n.is_empty() { None } else { Some(n) };
                                }
                            }
                            VaultItemPayload::SecureNote(n) => {
                                if let Some(c) = content {
                                    n.content = c;
                                }
                            }
                            VaultItemPayload::Card(c) => {
                                if let Some(n) = notes {
                                    c.notes = if n.is_empty() { None } else { Some(n) };
                                }
                            }
                            VaultItemPayload::TotpSeed(t) => {
                                if let Some(s) = totp {
                                    t.secret_base32 = s;
                                }
                            }
                        }
                    })?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&updated.metadata()).map_err(|e| e.to_string())?);
                    } else {
                        println!("Updated {} (rev {})", updated.title, updated.revision);
                    }
                    Ok(())
                }
                ItemAction::Delete { query } => {
                    let target = store.find_item(&vk, &query, false)?;
                    let deleted = store.set_item_deleted(&vk, target.id, true)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&deleted.metadata()).map_err(|e| e.to_string())?);
                    } else {
                        println!("Moved '{}' ({}) to trash.", deleted.title, deleted.id);
                    }
                    Ok(())
                }
                ItemAction::History { query, restore } => {
                    let target = store.find_item(&vk, &query, false)?;
                    if let Some(index) = restore {
                        if index == 0 || index > target.password_history.len() {
                            return Err(format!(
                                "invalid history index {index} (item has {} history entries)",
                                target.password_history.len()
                            ));
                        }
                        let historical_pw = target.password_history[index - 1].pw.clone();
                        let updated = store.update_item(&vk, target.id, |it| {
                            if let VaultItemPayload::Login(l) = &mut it.payload {
                                let prev = std::mem::replace(&mut l.password, historical_pw.clone());
                                if !prev.is_empty() && prev != historical_pw {
                                    it.password_history.push(
                                        vault_core::models::PasswordHistoryEntry {
                                            pw: prev,
                                            at: Utc::now().to_rfc3339(),
                                        },
                                    );
                                }
                            }
                        })?;
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&updated.metadata())
                                    .map_err(|e| e.to_string())?
                            );
                        } else {
                            println!(
                                "Restored password #{} for '{}' (rev {}).",
                                index, updated.title, updated.revision
                            );
                        }
                    } else if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&target.password_history)
                                .map_err(|e| e.to_string())?
                        );
                    } else if target.password_history.is_empty() {
                        println!("No password history for '{}'.", target.title);
                    } else {
                        println!("Password history for '{}':", target.title);
                        for (i, entry) in target.password_history.iter().enumerate() {
                            println!("  {}. [{}] {}", i + 1, entry.at, entry.pw);
                        }
                    }
                    Ok(())
                }
            }
        }
        Commands::Trash { action } => {
            let mut store = open_store(cli.vault)?;
            match action {
                TrashAction::Empty => {
                    let removed = store.empty_trash()?;
                    if cli.json {
                        println!("{}", json!({ "removed": removed }));
                    } else {
                        println!("Emptied trash ({removed} items permanently removed).");
                    }
                    Ok(())
                }
                TrashAction::List => {
                    let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                    let vk = store.unlock(pw)?;
                    let items = store.list_items(&vk, true)?;
                    if cli.json {
                        let meta: Vec<_> = items.iter().map(|i| i.metadata()).collect();
                        println!("{}", serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?);
                    } else if items.is_empty() {
                        println!("Trash is empty.");
                    } else {
                        for item in &items {
                            println!("{}  [{:?}]  {}", item.id, item.kind(), item.title);
                        }
                    }
                    Ok(())
                }
                TrashAction::Restore { query } => {
                    let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                    let vk = store.unlock(pw)?;
                    let target = store.find_item(&vk, &query, true)?;
                    let restored = store.set_item_deleted(&vk, target.id, false)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&restored.metadata()).map_err(|e| e.to_string())?);
                    } else {
                        println!("Restored '{}' ({}).", restored.title, restored.id);
                    }
                    Ok(())
                }
            }
        }
        Commands::Audit => {
            let store = open_store(cli.vault)?;
            let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
            let vk = store.unlock(pw)?;
            let (report, health) = store.audit(&vk)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "health": health,
                        "report": report,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("Vault Health Score: {}/100", health.score);
                println!("Total logins:       {}", health.total_items);
                println!("Weak passwords:     {}", health.weak_count);
                println!("Reused passwords:   {}", health.reused_count);
                println!("HTTP-only URLs:     {}", health.http_only_count);
                println!("Missing TOTP:       {}", health.missing_totp_count);
                if !report.findings.is_empty() {
                    println!("\nFindings:");
                    for f in &report.findings {
                        println!("  - [{:?}] {}: {}", f.strength, f.title, f.issues.join(", "));
                    }
                }
            }
            Ok(())
        }
        Commands::Gen {
            length,
            no_upper,
            no_lower,
            no_digits,
            no_symbols,
            include_ambiguous,
        } => {
            let opts = PasswordOptions {
                length,
                uppercase: !no_upper,
                lowercase: !no_lower,
                digits: !no_digits,
                symbols: !no_symbols,
                exclude_ambiguous: !include_ambiguous,
            };
            let pw = generate_password(&opts).map_err(|e| e.to_string())?;
            println!("{pw}");
            Ok(())
        }
        Commands::Passphrase { words, separator } => {
            let p = generate_passphrase(words, &separator).map_err(|e| e.to_string())?;
            println!("{p}");
            Ok(())
        }
        Commands::Totp { secret, item } => {
            let now = Utc::now().timestamp() as u64;
            let cfg = if let Some(query) = item {
                let store = open_store(cli.vault)?;
                let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                let vk = store.unlock(pw)?;
                let found = store.find_item(&vk, &query, false)?;
                match &found.payload {
                    VaultItemPayload::Login(l) => {
                        let raw = l
                            .totp_secret
                            .as_deref()
                            .ok_or_else(|| format!("item '{}' has no TOTP secret", found.title))?;
                        totp_config_from_str(raw)?
                    }
                    VaultItemPayload::TotpSeed(t) => TotpConfig {
                        secret_base32: t.secret_base32.clone(),
                        digits: t.digits,
                        period: t.period,
                        algorithm: TotpAlgorithm::Sha1,
                    },
                    _ => return Err(format!("item '{}' does not contain TOTP data", found.title)),
                }
            } else if let Some(raw) = secret {
                totp_config_from_str(&raw)?
            } else {
                return Err("provide a <secret> or --item <id|title>".into());
            };
            let code = compute_totp(&cfg, now).map_err(|e| e.to_string())?;
            println!("{code}");
            Ok(())
        }
        Commands::Hibp { password } => {
            let (prefix, suffix) = hibp_k_anonymity_parts(&password);
            if cli.json {
                println!("{}", json!({ "prefix": prefix, "suffix": suffix }));
            } else {
                println!("prefix={prefix} suffix={suffix}");
            }
            Ok(())
        }
        Commands::Export { format } => match format {
            ExportFormat::Encrypted { output } => {
                let store = open_store(cli.vault)?;
                let bundle = store.export_encrypted()?;
                let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
                write_or_print(output, &json)
            }
            ExportFormat::Csv { output } => {
                let store = open_store(cli.vault)?;
                let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                let vk = store.unlock(pw)?;
                let csv = store.export_csv(&vk)?;
                write_or_print(output, &csv)
            }
            ExportFormat::K8s { name, key, value } => {
                print_k8s(&name, &key, &value);
                Ok(())
            }
            ExportFormat::Tfvars { key, value } => {
                print_tfvars(&key, &value);
                Ok(())
            }
            ExportFormat::Eso { name, remote_key } => {
                println!(
                    "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: {name}\nspec:\n  refreshInterval: 1h\n  secretStoreRef:\n    name: pangolin-sync-store\n    kind: ClusterSecretStore\n  data:\n    - secretKey: secret\n      remoteRef:\n        key: {remote_key}"
                );
                Ok(())
            }
        },
        Commands::ExportK8sLegacy { name, key, value } => {
            print_k8s(&name, &key, &value);
            Ok(())
        }
        Commands::ExportTfvarsLegacy { key, value } => {
            print_tfvars(&key, &value);
            Ok(())
        }
        Commands::Import { format } => match format {
            ImportFormat::Csv { file } => {
                let csv = fs::read_to_string(&file)
                    .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
                let mut store = open_store(cli.vault)?;
                let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                let vk = store.unlock(pw)?;
                let count = store.import_csv(&vk, &csv)?;
                if cli.json {
                    println!("{}", json!({ "imported": count }));
                } else {
                    println!("Imported {count} login(s).");
                }
                Ok(())
            }
            ImportFormat::Encrypted { file } => {
                let raw = fs::read_to_string(&file)
                    .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
                let bundle: vault_core::VaultExportBundle =
                    serde_json::from_str(&raw).map_err(|e| format!("invalid backup JSON: {e}"))?;
                let mut store = open_store(cli.vault)?;
                let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                let vk = store.unlock(pw.clone())?;
                let backup_pw = match env::var("PANGOLIN_BACKUP_PASSWORD") {
                    Ok(v) if !v.is_empty() => v,
                    _ => pw,
                };
                let incoming = vault_core::importers::decrypt_export_bundle(&bundle, &backup_pw)
                    .map_err(|e| format!("failed to decrypt backup: {e}"))?;
                let existing_ids: std::collections::HashSet<_> = store
                    .list_items(&vk, true)?
                    .into_iter()
                    .map(|i| i.id)
                    .collect();
                let mut merged = 0usize;
                let mut skipped = 0usize;
                for item in incoming {
                    if existing_ids.contains(&item.id) {
                        skipped += 1;
                        continue;
                    }
                    store.add_item(&vk, item)?;
                    merged += 1;
                }
                if cli.json {
                    println!("{}", json!({ "imported": merged, "skipped": skipped }));
                } else {
                    println!("Restored {merged} item(s) from encrypted backup ({skipped} already present).");
                }
                Ok(())
            }
            ImportFormat::Bitwarden { ref file }
            | ImportFormat::Keepass { ref file }
            | ImportFormat::OnePassword { ref file } => {
                let raw = fs::read_to_string(file)
                    .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
                let items = match format {
                    ImportFormat::Bitwarden { .. } => {
                        vault_core::importers::import_bitwarden_json(&raw)
                    }
                    ImportFormat::Keepass { .. } => vault_core::importers::import_keepass_csv(&raw),
                    ImportFormat::OnePassword { .. } => {
                        vault_core::importers::import_1password_csv(&raw)
                    }
                    _ => unreachable!(),
                }
                .map_err(|e| e.to_string())?;
                let mut store = open_store(cli.vault)?;
                let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                let vk = store.unlock(pw)?;
                let count = items.len();
                for item in items {
                    store.add_item(&vk, item)?;
                }
                if cli.json {
                    println!("{}", json!({ "imported": count }));
                } else {
                    println!("Imported {count} item(s).");
                }
                Ok(())
            }
        },
        Commands::Backup { action } => match action {
            BackupAction::Create { max } => {
                let store = open_store(cli.vault)?;
                let dst = store.create_rotated_backup(max)?;
                if cli.json {
                    println!("{}", json!({ "backup_path": dst.to_string_lossy() }));
                } else {
                    println!("Backup created at {}", dst.display());
                }
                Ok(())
            }
        },
        Commands::Run { env_file, cmd } => {
            let mut candidates: Vec<(String, String)> = env::vars()
                .filter(|(_, v)| v.starts_with("pangolin://"))
                .collect();

            if let Some(path) = env_file {
                let content = fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some((k, v)) = trimmed.split_once('=') {
                        let key = k.trim().to_string();
                        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                        candidates.push((key, val));
                    }
                }
            }

            let mut injected: Vec<(String, String)> = Vec::new();
            let needs_vault = candidates.iter().any(|(_, v)| v.starts_with("pangolin://"));
            if needs_vault {
                let store = open_store(cli.vault)?;
                let pw = read_secret("Master password: ", "PANGOLIN_MASTER_PASSWORD")?;
                let vk = store.unlock(pw)?;
                for (key, val) in candidates {
                    if let Some(rest) = val.strip_prefix("pangolin://") {
                        let (item_query, field) = rest.rsplit_once('/').ok_or_else(|| {
                            format!("invalid pangolin:// reference for {key}: expected pangolin://<item>/<field>")
                        })?;
                        let item = store.find_item(&vk, item_query, false)?;
                        let secret = extract_field(&item, field)?;
                        injected.push((key, secret));
                    } else {
                        injected.push((key, val));
                    }
                }
            } else {
                injected = candidates;
            }

            let mut child = Command::new(&cmd[0]);
            child
                .args(&cmd[1..])
                .env("PANGOLIN_SESSION", "1")
                .env(
                    "PANGOLIN_CI_MODE",
                    if env::var("PANGOLIN_SERVICE_TOKEN").is_ok() {
                        "1"
                    } else {
                        "0"
                    },
                );
            for (k, v) in &injected {
                child.env(k, v);
            }
            let status = child.status().map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("command exited with status {status}"))
            }
        }
        Commands::GitCredential { action } => match action.as_str() {
            "get" => {
                let mut request = HashMap::new();
                for result in io::stdin().lock().lines() {
                    let line = result.map_err(|e| e.to_string())?;
                    if line.is_empty() {
                        break;
                    }
                    if let Some((key, value)) = line.split_once('=') {
                        request.insert(key.to_owned(), value.to_owned());
                    }
                }
                let allowed_origin = env::var("PANGOLIN_GIT_ORIGIN").ok();
                let token = env::var("PANGOLIN_GIT_TOKEN").ok();
                let username = env::var("PANGOLIN_GIT_USER")
                    .ok()
                    .or_else(|| request.get("username").cloned());
                if let (Some(origin), Some(username), Some(token)) =
                    (allowed_origin, username, token)
                {
                    if git_scope_matches(&origin, &request)
                        && !username.is_empty()
                        && !token.is_empty()
                        && !username.contains(['\r', '\n', '\0'])
                        && !token.contains(['\r', '\n', '\0'])
                    {
                        println!("username={username}\npassword={token}\n");
                    }
                }
                Ok(())
            }
            "store" | "erase" => Ok(()),
            _ => Err("usage: pangolin git-credential <get|store|erase>".into()),
        },
        Commands::Doctor => {
            let store = open_store(cli.vault)?;
            let st = store.status();
            let bio = vault_core::passkeys::detect_biometric_provider();
            let mlock = vault_core::crypto_v2::memory_lock_supported();
            if cli.json {
                println!(
                    "{}",
                    json!({
                        "vault_path": st.path,
                        "initialized": st.initialized,
                        "active_items": st.item_count,
                        "memory_lock_supported": mlock,
                        "biometric_provider": bio,
                    })
                );
            } else {
                println!("Pangolin Doctor");
                println!("  Vault path:    {}", st.path);
                println!("  Initialized:   {}", st.initialized);
                println!("  Active items:  {}", st.item_count);
                println!("  Memory lock:   {}", mlock);
                println!("  Biometrics:    {:?}", bio);
            }
            Ok(())
        }
        Commands::Diff { file } => {
            let raw = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
            let bundle: vault_core::VaultExportBundle =
                serde_json::from_str(&raw).map_err(|e| format!("invalid backup JSON: {e}"))?;
            let store = open_store(cli.vault)?;
            let local_bundle = store.export_encrypted()?;
            let local_root = vault_core::crypto_v2::compute_vault_merkle_root(&local_bundle.items);
            let other_root = vault_core::crypto_v2::compute_vault_merkle_root(&bundle.items);
            let local_ids: std::collections::HashSet<_> =
                local_bundle.items.iter().map(|i| i.id).collect();
            let other_ids: std::collections::HashSet<_> =
                bundle.items.iter().map(|i| i.id).collect();
            let only_local = local_ids.difference(&other_ids).count();
            let only_other = other_ids.difference(&local_ids).count();
            if cli.json {
                println!(
                    "{}",
                    json!({
                        "identical": local_root == other_root,
                        "local_merkle_root": local_root,
                        "backup_merkle_root": other_root,
                        "only_in_local": only_local,
                        "only_in_backup": only_other,
                    })
                );
            } else {
                println!("Local Merkle:  {local_root}");
                println!("Backup Merkle: {other_root}");
                println!("Identical:     {}", local_root == other_root);
                println!("Only local:    {only_local} | Only backup: {only_other}");
            }
            Ok(())
        }
        Commands::ServiceToken { scope } => {
            let token = format!("pgl_svc_{scope}_{}", uuid::Uuid::new_v4().simple());
            if cli.json {
                println!("{}", json!({ "scope": scope, "token": token }));
            } else {
                println!("{token}");
            }
            Ok(())
        }
        Commands::SshAgent => {
            println!("Pangolin SSH Agent: ready (connect via vault-daemon SSH agent protocol)");
            Ok(())
        }
        Commands::GpgAgent => {
            println!("Pangolin GPG Agent: ready (use `git config --global gpg.format ssh` with Pangolin SSH keys)");
            Ok(())
        }
        Commands::Completions { shell } => {
            let sh = match shell {
                ShellArg::Bash => Shell::Bash,
                ShellArg::Zsh => Shell::Zsh,
                ShellArg::Fish => Shell::Fish,
            };
            let mut cmd = Cli::command();
            generate(sh, &mut cmd, "pangolin", &mut io::stdout());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{LoginData, SecureNoteData, VaultItem};

    #[test]
    fn git_credentials_match_the_configured_origin_and_path() {
        let mut request = [
            ("protocol".into(), "https".into()),
            ("host".into(), "example.com".into()),
            ("path".into(), "org/repo.git".into()),
        ]
        .into_iter()
        .collect();
        assert!(git_scope_matches(
            "https://example.com/org/repo.git",
            &request
        ));
        assert!(git_scope_matches("https://example.com", &request));
        assert!(!git_scope_matches("http://example.com", &request));
        assert!(!git_scope_matches("https://another.example", &request));
        request.remove("path");
        assert!(!git_scope_matches(
            "https://example.com/org/repo.git",
            &request
        ));
    }

    #[test]
    fn vault_full_lifecycle_parity() {
        let dir = env::temp_dir().join(format!("pangolin-cli-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.pangolin.json");

        let mut store = VaultStore::open(vault_path.clone());
        assert!(!store.status().initialized);

        // Init + recovery key
        let init = store.init("master-pass-123!".into()).unwrap();
        assert!(store.status().initialized);
        assert!(store.status().has_recovery_key);

        // Wrong password fails
        assert_eq!(
            store.unlock("wrong".into()).unwrap_err(),
            "INVALID_MASTER_PASSWORD"
        );
        let vk = store.unlock("master-pass-123!".into()).unwrap();

        // Add login, note, card, totp
        let login = VaultItem::new_login(
            "GitHub",
            LoginData {
                username: "alice".into(),
                password: "weak".into(),
                urls: vec!["https://github.com".into()],
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
                notes: Some("work".into()),
            },
        );
        let login_id = login.id;
        store.add_item(&vk, login).unwrap();
        store
            .add_item(
                &vk,
                VaultItem::new_secure_note(
                    "Recovery Notes",
                    SecureNoteData {
                        content: "secret note".into(),
                    },
                ),
            )
            .unwrap();

        assert_eq!(store.list_items(&vk, false).unwrap().len(), 2);

        // Update login password -> records password_history
        let updated = store
            .update_item(&vk, login_id, |i| {
                if let VaultItemPayload::Login(l) = &mut i.payload {
                    l.password = "Str0ng!Pass#2026".into();
                }
            })
            .unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(updated.password_history.len(), 1);
        assert_eq!(updated.password_history[0].pw, "weak");

        // Field extraction & TOTP
        assert_eq!(extract_field(&updated, "username").unwrap(), "alice");
        assert_eq!(extract_field(&updated, "totp").unwrap().len(), 6);

        // Audit + health score
        let (_report, health) = store.audit(&vk).unwrap();
        assert_eq!(health.total_items, 1);

        // Soft delete -> trash -> restore -> delete -> empty trash
        store.set_item_deleted(&vk, login_id, true).unwrap();
        assert_eq!(store.list_items(&vk, false).unwrap().len(), 1);
        assert_eq!(store.list_items(&vk, true).unwrap().len(), 1);
        store.set_item_deleted(&vk, login_id, false).unwrap();
        assert_eq!(store.list_items(&vk, false).unwrap().len(), 2);
        store.set_item_deleted(&vk, login_id, true).unwrap();
        assert_eq!(store.empty_trash().unwrap(), 1);
        assert_eq!(store.list_items(&vk, true).unwrap().len(), 0);

        // CSV export & import
        let csv = "name,url,username,password,notes\nExample,https://example.com,bob,Pass123!,hi\n";
        assert_eq!(store.import_csv(&vk, csv).unwrap(), 1);
        let exported_csv = store.export_csv(&vk).unwrap();
        assert!(exported_csv.contains("Example"));

        // Encrypted export bundle
        let bundle = store.export_encrypted().unwrap();
        assert_eq!(bundle.format_version, 1);

        // Rotated backup
        let backup = store.create_rotated_backup(2).unwrap();
        assert!(backup.exists());

        // Change master password
        store
            .change_master_password("master-pass-123!".into(), "new-master-456!".into())
            .unwrap();
        assert!(store.unlock("master-pass-123!".into()).is_err());
        assert!(store.unlock("new-master-456!".into()).is_ok());

        // Recover with recovery key
        store
            .recover(init.recovery_key, "recovered-789!".into())
            .unwrap();
        let vk2 = store.unlock("recovered-789!".into()).unwrap();
        assert_eq!(store.list_items(&vk2, false).unwrap().len(), 2);

        // Reset
        store.reset().unwrap();
        assert!(!store.status().initialized);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_vault_blocks_init() {
        let dir = env::temp_dir().join(format!("pangolin-cli-corrupt-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.pangolin.json");
        fs::write(&vault_path, b"{not valid json").unwrap();

        let mut store = VaultStore::open(vault_path);
        assert!(store.status().storage_error.is_some());
        assert!(store.init("pass".into()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

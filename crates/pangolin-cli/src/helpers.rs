use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use chrono::Utc;
use serde_json::json;
use vault_core::{
    compute_totp, generate_password, parse_otpauth_uri, CardData, LoginData, PasswordOptions,
    SecureNoteData, TotpAlgorithm, TotpConfig, TotpSeedData, VaultItem, VaultItemPayload,
};

use crate::cli::AddItemKind;

pub(crate) fn totp_config_from_str(raw: &str) -> Result<TotpConfig, String> {
    if raw.starts_with("otpauth://") {
        parse_otpauth_uri(raw).map_err(|e| e.to_string())
    } else {
        Ok(TotpConfig {
            secret_base32: raw.to_string(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        })
    }
}

pub(crate) fn build_new_item(kind: AddItemKind) -> Result<VaultItem, String> {
    match kind {
        AddItemKind::Login {
            title,
            username,
            password,
            urls,
            totp,
            notes,
            folder,
            tags,
            favorite,
        } => {
            let pw = match password {
                Some(p) => p,
                None => {
                    generate_password(&PasswordOptions::default()).map_err(|e| e.to_string())?
                }
            };
            let mut item = VaultItem::new_login(
                title,
                LoginData {
                    username,
                    password: pw,
                    urls,
                    totp_secret: totp,
                    notes,
                },
            );
            item.folder = folder;
            item.tags = tags;
            item.favorite = favorite;
            Ok(item)
        }
        AddItemKind::Note {
            title,
            content,
            folder,
            tags,
            favorite,
        } => {
            let mut item = VaultItem::new_secure_note(title, SecureNoteData { content });
            item.folder = folder;
            item.tags = tags;
            item.favorite = favorite;
            Ok(item)
        }
        AddItemKind::Card {
            title,
            cardholder,
            number,
            exp_month,
            exp_year,
            cvv,
            notes,
            folder,
            tags,
            favorite,
        } => {
            let now = Utc::now();
            Ok(VaultItem {
                id: uuid::Uuid::new_v4(),
                title,
                folder,
                tags,
                favorite,
                payload: VaultItemPayload::Card(CardData {
                    cardholder_name: cardholder,
                    number,
                    exp_month,
                    exp_year,
                    cvv,
                    notes,
                }),
                custom_fields: None,
                password_history: Vec::new(),
                created_at: now,
                updated_at: now,
                revision: 1,
                deleted: false,
            })
        }
        AddItemKind::Totp {
            title,
            issuer,
            account,
            secret,
            digits,
            period,
            folder,
            tags,
            favorite,
        } => {
            let now = Utc::now();
            Ok(VaultItem {
                id: uuid::Uuid::new_v4(),
                title,
                folder,
                tags,
                favorite,
                payload: VaultItemPayload::TotpSeed(TotpSeedData {
                    issuer,
                    account_name: account,
                    secret_base32: secret,
                    digits,
                    period,
                }),
                custom_fields: None,
                password_history: Vec::new(),
                created_at: now,
                updated_at: now,
                revision: 1,
                deleted: false,
            })
        }
    }
}

pub(crate) fn extract_field(item: &VaultItem, field: &str) -> Result<String, String> {
    match (&item.payload, field) {
        (VaultItemPayload::Login(l), "username") => Ok(l.username.clone()),
        (VaultItemPayload::Login(l), "password") => Ok(l.password.clone()),
        (VaultItemPayload::Login(l), "notes") => Ok(l.notes.clone().unwrap_or_default()),
        (VaultItemPayload::Login(l), "totp") => {
            let raw = l
                .totp_secret
                .as_deref()
                .ok_or("item has no TOTP secret")?;
            let cfg = totp_config_from_str(raw)?;
            compute_totp(&cfg, Utc::now().timestamp() as u64).map_err(|e| e.to_string())
        }
        (VaultItemPayload::SecureNote(n), "content") => Ok(n.content.clone()),
        (VaultItemPayload::Card(c), "cardholder") => Ok(c.cardholder_name.clone()),
        (VaultItemPayload::Card(c), "number") => Ok(c.number.clone()),
        (VaultItemPayload::Card(c), "cvv") => Ok(c.cvv.clone()),
        (VaultItemPayload::Card(c), "notes") => Ok(c.notes.clone().unwrap_or_default()),
        (VaultItemPayload::TotpSeed(t), "totp") => compute_totp(
            &TotpConfig {
                secret_base32: t.secret_base32.clone(),
                digits: t.digits,
                period: t.period,
                algorithm: TotpAlgorithm::Sha1,
            },
            Utc::now().timestamp() as u64,
        )
        .map_err(|e| e.to_string()),
        (VaultItemPayload::TotpSeed(t), "secret") => Ok(t.secret_base32.clone()),
        _ => Err(format!("field '{field}' not available for this item type")),
    }
}

pub(crate) fn print_item_human(item: &VaultItem) {
    println!("ID:       {}", item.id);
    println!("Title:    {}", item.title);
    println!("Kind:     {:?}", item.kind());
    if let Some(f) = &item.folder {
        println!("Folder:   {f}");
    }
    if !item.tags.is_empty() {
        println!("Tags:     {}", item.tags.join(", "));
    }
    println!("Favorite: {}", item.favorite);
    println!("Revision: {}", item.revision);
    match &item.payload {
        VaultItemPayload::Login(l) => {
            println!("Username: {}", l.username);
            println!("Password: {}", l.password);
            if !l.urls.is_empty() {
                println!("URLs:     {}", l.urls.join(", "));
            }
            if l.totp_secret.is_some() {
                println!("TOTP:     configured");
            }
            if let Some(n) = &l.notes {
                println!("Notes:    {n}");
            }
        }
        VaultItemPayload::SecureNote(n) => {
            println!("Content:\n{}", n.content);
        }
        VaultItemPayload::Card(c) => {
            println!("Holder:   {}", c.cardholder_name);
            println!("Number:   {}", c.number);
            println!("Expires:  {:02}/{}", c.exp_month, c.exp_year);
            println!("CVV:      {}", c.cvv);
            if let Some(n) = &c.notes {
                println!("Notes:    {n}");
            }
        }
        VaultItemPayload::TotpSeed(t) => {
            println!("Issuer:   {}", t.issuer);
            println!("Account:  {}", t.account_name);
            println!("Digits:   {} ({}s)", t.digits, t.period);
        }
    }
}

pub(crate) fn write_or_print(output: Option<PathBuf>, content: &str) -> Result<(), String> {
    match output {
        Some(path) => {
            fs::write(&path, content).map_err(|e| e.to_string())?;
            println!("Wrote {}", path.display());
            Ok(())
        }
        None => {
            println!("{content}");
            Ok(())
        }
    }
}

pub(crate) fn print_k8s(name: &str, key: &str, value: &str) {
    println!(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {name}\ntype: Opaque\nstringData:\n  {key}: \"{value}\""
    );
}

pub(crate) fn print_tfvars(key: &str, value: &str) {
    println!("{}", json!({ key: value }));
}

pub(crate) fn git_scope_matches(origin: &str, request: &HashMap<String, String>) -> bool {
    let Ok(allowed) = url::Url::parse(origin) else {
        return false;
    };
    let (Some(scheme), Some(authority)) = (request.get("protocol"), request.get("host")) else {
        return false;
    };
    if !matches!(scheme.as_str(), "http" | "https")
        || !allowed.username().is_empty()
        || allowed.password().is_some()
        || allowed.query().is_some()
        || allowed.fragment().is_some()
        || authority.contains(['/', '\\', '?', '#', '@', '%', '\t', '\r', '\n', ' '])
    {
        return false;
    }
    let Ok(request_origin) = url::Url::parse(&format!("{scheme}://{authority}/")) else {
        return false;
    };
    if allowed.origin() != request_origin.origin() {
        return false;
    }
    let allowed_path = allowed.path().trim_start_matches('/');
    allowed_path.is_empty() || request.get("path").is_some_and(|path| path == allowed_path)
}

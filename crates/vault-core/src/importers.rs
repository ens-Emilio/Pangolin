use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;

use crate::crypto::{derive_key_bundle, VaultKey};
use crate::error::{Result, VaultError};
use crate::models::{LoginData, SecureNoteData, VaultExportBundle, VaultItem};

/// Decrypts all active items from an encrypted `VaultExportBundle` using the backup's master password.
pub fn decrypt_export_bundle(
    bundle: &VaultExportBundle,
    backup_password: &str,
) -> Result<Vec<VaultItem>> {
    if bundle.format_version != 1 {
        return Err(VaultError::Encoding(format!(
            "unsupported export bundle version: {}",
            bundle.format_version
        )));
    }
    let salt = B64
        .decode(&bundle.salt_b64)
        .map_err(|e| VaultError::Encoding(e.to_string()))?;
    let key_bundle = derive_key_bundle(backup_password.as_bytes(), &salt, bundle.kdf_params)?;
    let vk = VaultKey::unwrap(&bundle.wrapped_vault_key, &key_bundle.master_encryption_key)?;
    let mut items = Vec::new();
    for enc in &bundle.items {
        if enc.deleted {
            continue;
        }
        items.push(enc.decrypt(&vk)?);
    }
    Ok(items)
}

#[derive(Debug, Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BitwardenFolder>,
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Debug, Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(rename = "type")]
    item_type: u8,
    name: String,
    folder_id: Option<String>,
    #[serde(default)]
    favorite: bool,
    notes: Option<String>,
    login: Option<BitwardenLogin>,
}

#[derive(Debug, Deserialize)]
struct BitwardenLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
}

#[derive(Debug, Deserialize)]
struct BitwardenUri {
    uri: Option<String>,
}

/// Imports logins and secure notes from an unencrypted Bitwarden JSON export.
pub fn import_bitwarden_json(json_str: &str) -> Result<Vec<VaultItem>> {
    let parsed: BitwardenExport = serde_json::from_str(json_str)?;
    if parsed.encrypted {
        return Err(VaultError::Encoding(
            "encrypted Bitwarden JSON is not supported; export as unencrypted JSON".into(),
        ));
    }
    let folder_map: HashMap<String, String> = parsed
        .folders
        .into_iter()
        .map(|f| (f.id, f.name))
        .collect();

    let mut out = Vec::new();
    for bw in parsed.items {
        let folder = bw
            .folder_id
            .as_ref()
            .and_then(|id| folder_map.get(id))
            .cloned();
        match bw.item_type {
            1 => {
                if let Some(login) = bw.login {
                    let urls: Vec<String> = login
                        .uris
                        .into_iter()
                        .filter_map(|u| u.uri)
                        .filter(|u| !u.trim().is_empty())
                        .collect();
                    let mut item = VaultItem::new_login(
                        bw.name,
                        LoginData {
                            username: login.username.unwrap_or_default(),
                            password: login.password.unwrap_or_default(),
                            urls,
                            totp_secret: login.totp.filter(|s| !s.trim().is_empty()),
                            notes: bw.notes.filter(|s| !s.trim().is_empty()),
                        },
                    );
                    item.folder = folder;
                    item.favorite = bw.favorite;
                    out.push(item);
                }
            }
            2 => {
                let mut item = VaultItem::new_secure_note(
                    bw.name,
                    SecureNoteData {
                        content: bw.notes.unwrap_or_default(),
                    },
                );
                item.folder = folder;
                item.favorite = bw.favorite;
                out.push(item);
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Minimal RFC-4180 CSV parser handling quoted fields and embedded newlines.
fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|cell| !cell.trim().is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|cell| !cell.trim().is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|cell| !cell.trim().is_empty()) {
            rows.push(row);
        }
    }
    rows
}

fn col_index(headers: &[String], candidates: &[&str]) -> Option<usize> {
    for cand in candidates {
        if let Some(pos) = headers.iter().position(|h| h == cand) {
            return Some(pos);
        }
    }
    None
}

fn cell(row: &[String], idx: Option<usize>) -> String {
    idx.and_then(|i| row.get(i))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Imports logins from KeePass 2.x / KeePassXC CSV exports.
pub fn import_keepass_csv(csv_str: &str) -> Result<Vec<VaultItem>> {
    let rows = parse_csv_rows(csv_str);
    if rows.len() < 2 {
        return Ok(Vec::new());
    }
    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_lowercase())
        .collect();
    let idx_group = col_index(&headers, &["group", "folder"]);
    let idx_title = col_index(&headers, &["title", "account", "name"]);
    let idx_user = col_index(&headers, &["username", "login name", "user name"]);
    let idx_pass = col_index(&headers, &["password"]);
    let idx_url = col_index(&headers, &["url", "web site", "website"]);
    let idx_notes = col_index(&headers, &["notes", "comments"]);
    let idx_totp = col_index(&headers, &["totp", "otp"]);

    let mut out = Vec::new();
    for row in &rows[1..] {
        let title = cell(row, idx_title);
        let password = cell(row, idx_pass);
        if title.is_empty() && password.is_empty() {
            continue;
        }
        let url = cell(row, idx_url);
        let urls = if url.is_empty() { vec![] } else { vec![url] };
        let notes = cell(row, idx_notes);
        let totp = cell(row, idx_totp);
        let group = cell(row, idx_group);
        let mut item = VaultItem::new_login(
            if title.is_empty() {
                "Imported KeePass".into()
            } else {
                title
            },
            LoginData {
                username: cell(row, idx_user),
                password,
                urls,
                totp_secret: if totp.is_empty() { None } else { Some(totp) },
                notes: if notes.is_empty() { None } else { Some(notes) },
            },
        );
        if !group.is_empty() {
            item.folder = Some(group);
        }
        out.push(item);
    }
    Ok(out)
}

/// Imports logins from 1Password CSV exports.
pub fn import_1password_csv(csv_str: &str) -> Result<Vec<VaultItem>> {
    let rows = parse_csv_rows(csv_str);
    if rows.len() < 2 {
        return Ok(Vec::new());
    }
    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_lowercase())
        .collect();
    let idx_title = col_index(&headers, &["title", "name"]);
    let idx_url = col_index(&headers, &["url", "website"]);
    let idx_user = col_index(&headers, &["username", "email"]);
    let idx_pass = col_index(&headers, &["password"]);
    let idx_totp = col_index(&headers, &["otpauth", "totp", "one-time password"]);
    let idx_notes = col_index(&headers, &["notes", "notesplain"]);
    let idx_tags = col_index(&headers, &["tags"]);
    let idx_fav = col_index(&headers, &["favorite"]);

    let mut out = Vec::new();
    for row in &rows[1..] {
        let title = cell(row, idx_title);
        let password = cell(row, idx_pass);
        if title.is_empty() && password.is_empty() {
            continue;
        }
        let url = cell(row, idx_url);
        let urls = if url.is_empty() { vec![] } else { vec![url] };
        let totp = cell(row, idx_totp);
        let notes = cell(row, idx_notes);
        let tags_raw = cell(row, idx_tags);
        let tags: Vec<String> = tags_raw
            .split([';', ','])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let fav = matches!(
            cell(row, idx_fav).to_lowercase().as_str(),
            "true" | "1" | "yes"
        );

        let mut item = VaultItem::new_login(
            if title.is_empty() {
                "Imported 1Password".into()
            } else {
                title
            },
            LoginData {
                username: cell(row, idx_user),
                password,
                urls,
                totp_secret: if totp.is_empty() { None } else { Some(totp) },
                notes: if notes.is_empty() { None } else { Some(notes) },
            },
        );
        item.tags = tags;
        item.favorite = fav;
        out.push(item);
    }
    Ok(out)
}

/// #135 Imports logins from Chrome / Edge / Brave / Firefox CSV exports.
pub fn import_browser_csv(csv_str: &str) -> Result<Vec<VaultItem>> {
    import_keepass_csv(csv_str)
}

/// #136 Imports logins from Apple Passwords / Safari CSV exports (including OTPAuth).
pub fn import_apple_passwords_csv(csv_str: &str) -> Result<Vec<VaultItem>> {
    import_1password_csv(csv_str)
}

/// #137 Imports logins from Dashlane / LastPass CSV exports.
pub fn import_dashlane_lastpass_csv(csv_str: &str) -> Result<Vec<VaultItem>> {
    let rows = parse_csv_rows(csv_str);
    if rows.len() < 2 {
        return Ok(Vec::new());
    }
    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_lowercase())
        .collect();
    let idx_title = col_index(&headers, &["name", "title"]);
    let idx_url = col_index(&headers, &["url"]);
    let idx_user = col_index(&headers, &["username", "email"]);
    let idx_pass = col_index(&headers, &["password"]);
    let idx_notes = col_index(&headers, &["extra", "note", "notes"]);
    let idx_folder = col_index(&headers, &["grouping", "category", "folder"]);
    let idx_totp = col_index(&headers, &["totp", "otpsecret"]);

    let mut out = Vec::new();
    for row in &rows[1..] {
        let title = cell(row, idx_title);
        let password = cell(row, idx_pass);
        if title.is_empty() && password.is_empty() {
            continue;
        }
        let url = cell(row, idx_url);
        let urls = if url.is_empty() { vec![] } else { vec![url] };
        let notes = cell(row, idx_notes);
        let totp = cell(row, idx_totp);
        let folder = cell(row, idx_folder);
        let mut item = VaultItem::new_login(
            if title.is_empty() {
                "Imported Credential".into()
            } else {
                title
            },
            LoginData {
                username: cell(row, idx_user),
                password,
                urls,
                totp_secret: if totp.is_empty() { None } else { Some(totp) },
                notes: if notes.is_empty() { None } else { Some(notes) },
            },
        );
        if !folder.is_empty() {
            item.folder = Some(folder);
        }
        out.push(item);
    }
    Ok(out)
}

/// #138 Selective export filter by folder and/or tag.
pub fn filter_items_for_export(
    items: &[VaultItem],
    folder: Option<&str>,
    tag: Option<&str>,
) -> Vec<VaultItem> {
    items
        .iter()
        .filter(|i| !i.deleted)
        .filter(|i| folder.is_none_or(|f| i.folder.as_deref() == Some(f)))
        .filter(|i| tag.is_none_or(|t| i.tags.iter().any(|x| x.eq_ignore_ascii_case(t))))
        .cloned()
        .collect()
}

/// #139 Deduplicates login items sharing the same primary URL and username (keeps most recently updated).
pub fn deduplicate_vault_items(items: Vec<VaultItem>) -> (Vec<VaultItem>, usize) {
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut out: Vec<VaultItem> = Vec::new();
    let mut removed = 0usize;

    for item in items {
        if let crate::models::VaultItemPayload::Login(ref l) = item.payload {
            let key = (
                l.urls.first().cloned().unwrap_or_default().to_lowercase(),
                l.username.to_lowercase(),
            );
            if !key.0.is_empty() && !key.1.is_empty() {
                if let Some(&idx) = seen.get(&key) {
                    if item.updated_at > out[idx].updated_at {
                        out[idx] = item;
                    }
                    removed += 1;
                    continue;
                }
                seen.insert(key, out.len());
            }
        }
        out.push(item);
    }
    (out, removed)
}

/// #140 Renders a standalone HTML security audit report suitable for saving or printing to PDF.
pub fn render_audit_report_html(report: &crate::audit::AuditReport) -> String {
    let mut rows = String::new();
    for f in &report.findings {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{:?}</td><td>{}</td><td>{}</td></tr>\n",
            f.title.replace('<', "&lt;"),
            f.strength,
            if !f.reused_with.is_empty() { "Yes" } else { "No" },
            f.issues.join(", ").replace('<', "&lt;")
        ));
    }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Pangolin Security Audit</title></head><body><h1>Pangolin Security Audit Report</h1><p>Total logins: {} | Weak: {} | Reused: {}</p><table border=\"1\" cellpadding=\"6\"><thead><tr><th>Title</th><th>Strength</th><th>Reused</th><th>Issues</th></tr></thead><tbody>{}</tbody></table></body></html>",
        report.total_logins, report.weak_count, report.reused_count, rows
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_salt, KdfParams};
    use crate::models::{EncryptedItem, VaultItemPayload};
    use chrono::Utc;

    #[test]
    fn test_decrypt_export_bundle_roundtrip() {
        let salt = generate_salt();
        let params = KdfParams::test_fast();
        let keys = derive_key_bundle(b"backup-secret-pass", &salt, params).unwrap();
        let vk = VaultKey::generate();
        let wrapped = vk.wrap(&keys.master_encryption_key).unwrap();
        let item = VaultItem::new_login(
            "GitHub",
            LoginData {
                username: "octocat".into(),
                password: "s3cr3t-password!".into(),
                urls: vec!["https://github.com".into()],
                totp_secret: None,
                notes: None,
            },
        );
        let bundle = VaultExportBundle {
            format_version: 1,
            exported_at: Utc::now(),
            salt_b64: B64.encode(salt),
            kdf_params: params,
            wrapped_vault_key: wrapped,
            items: vec![EncryptedItem::encrypt(&item, &vk).unwrap()],
        };

        let decrypted = decrypt_export_bundle(&bundle, "backup-secret-pass").unwrap();
        assert_eq!(decrypted.len(), 1);
        assert_eq!(decrypted[0].title, "GitHub");
        assert!(decrypt_export_bundle(&bundle, "wrong-password").is_err());
    }

    #[test]
    fn test_import_bitwarden_json() {
        let raw = r#"{
          "encrypted": false,
          "folders": [{"id": "f1", "name": "Work"}],
          "items": [
            {
              "type": 1,
              "name": "GitLab",
              "folderId": "f1",
              "favorite": true,
              "notes": "prod",
              "login": {
                "username": "dev@example.com",
                "password": "pw1",
                "totp": "JBSWY3DPEHPK3PXP",
                "uris": [{"uri": "https://gitlab.com"}]
              }
            },
            {
              "type": 2,
              "name": "Recovery",
              "notes": "backup codes"
            }
          ]
        }"#;
        let items = import_bitwarden_json(raw).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].folder.as_deref(), Some("Work"));
        assert!(items[0].favorite);
        if let VaultItemPayload::Login(l) = &items[0].payload {
            assert_eq!(l.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        } else {
            panic!("expected login");
        }
    }

    #[test]
    fn test_import_keepass_and_1password_csv() {
        let kp = "Group,Title,Username,Password,URL,Notes,TOTP\nFinance,Bank,alice,pw123,https://bank.example,my note,JBSWY3DPEHPK3PXP\n";
        let kp_items = import_keepass_csv(kp).unwrap();
        assert_eq!(kp_items.len(), 1);
        assert_eq!(kp_items[0].folder.as_deref(), Some("Finance"));

        let op = "Title,Url,Username,Password,OTPAuth,Favorite,Tags,Notes\nAWS,https://aws.amazon.com,root,pw456,otpauth://totp/AWS?secret=JBSWY3DPEHPK3PXP,true,\"cloud;prod\",admin\n";
        let op_items = import_1password_csv(op).unwrap();
        assert_eq!(op_items.len(), 1);
        assert!(op_items[0].favorite);
        assert_eq!(op_items[0].tags, vec!["cloud", "prod"]);
    }
}

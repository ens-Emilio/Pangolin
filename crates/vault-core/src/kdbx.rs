//! KeePass 2.x XML & KDBX4-compatible encrypted envelope import/export (#47, #48).

use crate::crypto::{
    aead_decrypt, aead_encrypt, derive_master_key, expand_master_key, generate_salt, KdfParams,
};
use crate::error::{Result, VaultError};
use crate::models::{LoginData, VaultItem, VaultItemPayload};

pub const KDBX_SIG1: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
pub const KDBX_SIG2: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];
pub const KDBX_VER_MAJOR: u16 = 4;

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

/// Exports login items to KeePass 2.x compatible XML.
pub fn export_keepass_xml(items: &[VaultItem]) -> String {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeePassFile><Root><Group><Name>Pangolin</Name>\n");
    for item in items {
        if let VaultItemPayload::Login(login) = &item.payload {
            xml.push_str("<Entry>\n");
            xml.push_str(&format!(
                "  <String><Key>Title</Key><Value>{}</Value></String>\n",
                xml_escape(&item.metadata().title)
            ));
            xml.push_str(&format!(
                "  <String><Key>UserName</Key><Value>{}</Value></String>\n",
                xml_escape(&login.username)
            ));
            xml.push_str(&format!(
                "  <String><Key>Password</Key><Value>{}</Value></String>\n",
                xml_escape(&login.password)
            ));
            if let Some(url) = login.urls.first() {
                xml.push_str(&format!(
                    "  <String><Key>URL</Key><Value>{}</Value></String>\n",
                    xml_escape(url)
                ));
            }
            if let Some(notes) = &login.notes {
                xml.push_str(&format!(
                    "  <String><Key>Notes</Key><Value>{}</Value></String>\n",
                    xml_escape(notes)
                ));
            }
            xml.push_str("</Entry>\n");
        }
    }
    xml.push_str("</Group></Root></KeePassFile>\n");
    xml
}

fn extract_kv(entry_xml: &str, key: &str) -> Option<String> {
    let needle = format!("<Key>{}</Key><Value>", key);
    let start = entry_xml.find(&needle)? + needle.len();
    let rest = &entry_xml[start..];
    let end = rest.find("</Value>")?;
    Some(xml_unescape(&rest[..end]))
}

/// Imports KeePass 2.x XML entries into Pangolin `VaultItem`s.
pub fn import_keepass_xml(xml: &str) -> Vec<VaultItem> {
    let mut items = Vec::new();
    for chunk in xml.split("<Entry>").skip(1) {
        let entry = chunk.split("</Entry>").next().unwrap_or("");
        let title = extract_kv(entry, "Title").unwrap_or_else(|| "Imported Entry".to_string());
        let username = extract_kv(entry, "UserName").unwrap_or_default();
        let password = extract_kv(entry, "Password").unwrap_or_default();
        let url = extract_kv(entry, "URL").filter(|u| !u.is_empty());
        let notes = extract_kv(entry, "Notes").filter(|n| !n.is_empty());

        items.push(VaultItem::new_login(
            title,
            LoginData {
                username,
                password,
                urls: url.into_iter().collect(),
                totp_secret: None,
                notes,
            },
        ));
    }
    items
}

/// Seals items into a binary KDBX4-header encrypted container (Argon2id + XChaCha20-Poly1305).
pub fn export_kdbx_envelope(items: &[VaultItem], master_password: &str) -> Result<Vec<u8>> {
    let xml = export_keepass_xml(items);
    let salt = generate_salt();
    let kdf = KdfParams::wasm_default();
    let mk = derive_master_key(master_password.as_bytes(), &salt, kdf)?;
    let bundle = expand_master_key(&mk)?;
    let aad = b"pangolin-kdbx4-v1";
    let (nonce, ct) = aead_encrypt(bundle.master_encryption_key.as_bytes(), xml.as_bytes(), aad)?;

    let mut out = Vec::with_capacity(4 + 4 + 2 + 16 + 24 + ct.len());
    out.extend_from_slice(&KDBX_SIG1);
    out.extend_from_slice(&KDBX_SIG2);
    out.extend_from_slice(&KDBX_VER_MAJOR.to_le_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a binary KDBX4-header encrypted container and returns the imported items.
pub fn import_kdbx_envelope(bytes: &[u8], master_password: &str) -> Result<Vec<VaultItem>> {
    if bytes.len() < 50 || bytes[0..4] != KDBX_SIG1 || bytes[4..8] != KDBX_SIG2 {
        return Err(VaultError::Encoding("Not a valid KDBX container".into()));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[10..26]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[26..50]);
    let ct = &bytes[50..];

    let kdf = KdfParams::wasm_default();
    let mk = derive_master_key(master_password.as_bytes(), &salt, kdf)?;
    let bundle = expand_master_key(&mk)?;
    let plain = aead_decrypt(
        bundle.master_encryption_key.as_bytes(),
        &nonce,
        ct,
        b"pangolin-kdbx4-v1",
    )?;
    let xml = String::from_utf8(plain)
        .map_err(|_| VaultError::Encoding("Invalid UTF-8 inside KDBX payload".into()))?;
    Ok(import_keepass_xml(&xml))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kdbx_envelope_roundtrip() {
        let item = VaultItem::new_login(
            "GitHub",
            LoginData {
                username: "alice".into(),
                password: "S3cure!Password".into(),
                urls: vec!["https://github.com".into()],
                totp_secret: None,
                notes: Some("dev & ops".into()),
            },
        );

        let kdbx = export_kdbx_envelope(&[item], "master-pass-123").unwrap();
        assert_eq!(&kdbx[0..4], &KDBX_SIG1);
        let imported = import_kdbx_envelope(&kdbx, "master-pass-123").unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].metadata().title, "GitHub");
        if let VaultItemPayload::Login(l) = &imported[0].payload {
            assert_eq!(l.username, "alice");
            assert_eq!(l.password, "S3cure!Password");
            assert_eq!(l.notes.as_deref(), Some("dev & ops"));
        } else {
            panic!("expected login");
        }
    }
}

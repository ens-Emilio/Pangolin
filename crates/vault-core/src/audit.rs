use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{VaultItem, VaultItemPayload};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PasswordStrength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub item_id: Uuid,
    pub title: String,
    pub strength: PasswordStrength,
    pub reused_with: Vec<Uuid>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditReport {
    pub total_logins: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub findings: Vec<AuditFinding>,
}

pub fn evaluate_password_strength(password: &str) -> (PasswordStrength, Vec<String>) {
    let mut issues = Vec::new();
    let len = password.chars().count();
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_alphanumeric());

    let classes = [has_lower, has_upper, has_digit, has_symbol]
        .into_iter()
        .filter(|&b| b)
        .count();

    if len < 12 {
        issues.push("Password shorter than 12 characters".into());
    }
    if classes < 3 {
        issues.push("Use at least 3 character classes (upper, lower, digits, symbols)".into());
    }

    let strength = match (len, classes) {
        (0..=7, _) => PasswordStrength::VeryWeak,
        (8..=10, 0..=2) => PasswordStrength::Weak,
        (8..=11, _) => PasswordStrength::Fair,
        (12..=15, 3..=4) => PasswordStrength::Strong,
        (16.., 3..=4) => PasswordStrength::VeryStrong,
        _ => PasswordStrength::Fair,
    };

    (strength, issues)
}

pub fn audit_vault_items(items: &[VaultItem]) -> AuditReport {
    let mut by_password: HashMap<&str, Vec<Uuid>> = HashMap::new();
    let mut logins = Vec::new();

    for item in items.iter().filter(|i| !i.deleted) {
        if let VaultItemPayload::Login(login) = &item.payload {
            logins.push((item, login));
            by_password
                .entry(login.password.as_str())
                .or_default()
                .push(item.id);
        }
    }

    let mut weak_count = 0;
    let mut reused_count = 0;
    let mut findings = Vec::new();

    for (item, login) in &logins {
        let (strength, mut issues) = evaluate_password_strength(&login.password);
        let reused_with: Vec<Uuid> = by_password
            .get(login.password.as_str())
            .map(|ids| ids.iter().copied().filter(|id| *id != item.id).collect())
            .unwrap_or_default();

        if matches!(strength, PasswordStrength::VeryWeak | PasswordStrength::Weak) {
            weak_count += 1;
        }
        if !reused_with.is_empty() {
            reused_count += 1;
            issues.push(format!("Reused across {} other item(s)", reused_with.len()));
        }

        if !issues.is_empty() {
            findings.push(AuditFinding {
                item_id: item.id,
                title: item.title.clone(),
                strength,
                reused_with,
                issues,
            });
        }
    }

    AuditReport {
        total_logins: logins.len(),
        weak_count,
        reused_count,
        findings,
    }
}

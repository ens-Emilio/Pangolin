//! Team RBAC (#89), Org Password Policies (#90), Team Audit Logs (#91),
//! and SCIM v2 / OIDC Zero-Knowledge Provisioning (#92).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TeamRole {
    Reader,
    Editor,
    Admin,
}

impl TeamRole {
    pub fn can_read(self) -> bool {
        true
    }

    pub fn can_write(self) -> bool {
        matches!(self, TeamRole::Editor | TeamRole::Admin)
    }

    pub fn can_admin(self) -> bool {
        matches!(self, TeamRole::Admin)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrgPasswordPolicy {
    pub min_length: usize,
    pub require_2fa: bool,
    pub require_symbols: bool,
}

impl Default for OrgPasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 14,
            require_2fa: true,
            require_symbols: true,
        }
    }
}

impl OrgPasswordPolicy {
    pub fn validate(&self, password_len: usize, has_symbols: bool, has_2fa: bool) -> Result<(), String> {
        if password_len < self.min_length {
            return Err(format!("Password must be at least {} chars", self.min_length));
        }
        if self.require_symbols && !has_symbols {
            return Err("Password must include symbols".to_string());
        }
        if self.require_2fa && !has_2fa {
            return Err("Organization policy requires 2FA".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamAuditEntry {
    pub team_id: String,
    pub actor_email: String,
    pub action: String,
    pub target_item_id: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimUserProvision {
    pub external_id: String,
    pub user_name: String,
    pub active: bool,
    pub role: TeamRole,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcProviderConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub enforce_zk_client_key_derivation: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_team_rbac_and_org_policy() {
        assert!(TeamRole::Reader.can_read());
        assert!(!TeamRole::Reader.can_write());
        assert!(TeamRole::Editor.can_write());
        assert!(!TeamRole::Editor.can_admin());
        assert!(TeamRole::Admin.can_admin());

        let policy = OrgPasswordPolicy::default();
        assert!(policy.validate(16, true, true).is_ok());
        assert!(policy.validate(8, true, true).is_err());
        assert!(policy.validate(16, true, false).is_err());

        let scim = ScimUserProvision {
            external_id: "okta-123".into(),
            user_name: "bob@corp.example".into(),
            active: true,
            role: TeamRole::Editor,
        };
        assert!(scim.active);
        assert_eq!(scim.role, TeamRole::Editor);
    }
}

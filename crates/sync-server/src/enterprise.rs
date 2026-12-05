//! Pillars 8 & 9 (#171–#190): Real-Time Sync, Self-Hosting Observability,
//! Shared Collections, Send Pro, Emergency Access, Hash-Chained Audit Log & Device Revocation.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

// #171 Real-time sync change notification event (SSE / WebSocket payload)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncChangeEvent {
    pub user_id: Uuid,
    pub item_id: Uuid,
    pub cursor: i64,
    pub timestamp: DateTime<Utc>,
}

// #172–#174 Storage & Sync Backend Descriptor
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StorageBackendKind {
    Sqlite,
    Postgres,
    S3EncryptedBlob,
    WebDavEncryptedBlob,
    LanP2pMdns,
}

// #175 Adaptive Brute-Force Lockout Tracker
#[derive(Debug, Default)]
pub struct AdaptiveLockout {
    failures: HashMap<String, (u32, DateTime<Utc>)>,
}

impl AdaptiveLockout {
    pub fn record_failure(&mut self, key: &str, now: DateTime<Utc>) -> u64 {
        let entry = self.failures.entry(key.to_string()).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;
        if entry.0 >= 5 {
            15u64 << (entry.0 - 5).min(6)
        } else {
            0
        }
    }

    pub fn clear(&mut self, key: &str) {
        self.failures.remove(key);
    }
}

// #176 Prometheus Metrics Renderer
pub fn render_prometheus_metrics(active_challenges: usize, tracked_ips: usize) -> String {
    format!(
        "# HELP pangolin_sync_up Whether Pangolin sync-server is healthy.\n# TYPE pangolin_sync_up gauge\npangolin_sync_up 1\n# HELP pangolin_opaque_pending_challenges Pending OPAQUE login challenges.\n# TYPE pangolin_opaque_pending_challenges gauge\npangolin_opaque_pending_challenges {active_challenges}\n# HELP pangolin_rate_limit_tracked_ips Distinct IPs in rate-limit window.\n# TYPE pangolin_rate_limit_tracked_ips gauge\npangolin_rate_limit_tracked_ips {tracked_ips}\n"
    )
}

// #181–#182 Shared Collection with X25519 Member Key Envelopes & Key Rotation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedCollection {
    pub id: Uuid,
    pub name: String,
    pub key_version: u32,
    pub member_envelopes: HashMap<Uuid, String>,
}

impl SharedCollection {
    pub fn new(name: impl Into<String>, owner_id: Uuid, owner_envelope_b64: String) -> Self {
        let mut member_envelopes = HashMap::new();
        member_envelopes.insert(owner_id, owner_envelope_b64);
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            key_version: 1,
            member_envelopes,
        }
    }

    /// Removes a member and bumps `key_version` so remaining members re-key the collection.
    pub fn remove_member_and_rotate(&mut self, user_id: &Uuid) -> bool {
        if self.member_envelopes.remove(user_id).is_some() {
            self.key_version = self.key_version.saturating_add(1);
            true
        } else {
            false
        }
    }
}

// #183–#184 Pangolin Send Pro (password-protected, max views, expiration, file support)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendProRecord {
    pub id: Uuid,
    pub is_file: bool,
    pub ciphertext_b64: String,
    pub max_views: u32,
    pub current_views: u32,
    pub expires_at: DateTime<Utc>,
    pub password_protected: bool,
}

impl SendProRecord {
    pub fn consume_view(&mut self, now: DateTime<Utc>) -> Result<&str, &'static str> {
        if now > self.expires_at {
            return Err("send expired");
        }
        if self.current_views >= self.max_views {
            return Err("max views reached");
        }
        self.current_views += 1;
        Ok(&self.ciphertext_b64)
    }
}

// #185 Emergency Access Grant with Wait Period
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EmergencyStatus {
    Idle,
    Requested { requested_at: DateTime<Utc> },
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyAccessGrant {
    pub grantor_id: Uuid,
    pub grantee_id: Uuid,
    pub wait_hours: i64,
    pub status: EmergencyStatus,
}

impl EmergencyAccessGrant {
    pub fn can_auto_approve(&self, now: DateTime<Utc>) -> bool {
        match self.status {
            EmergencyStatus::Requested { requested_at } => {
                now >= requested_at + Duration::hours(self.wait_hours)
            }
            EmergencyStatus::Approved => true,
            _ => false,
        }
    }
}

// #187 Immutable Hash-Chained Team Audit Log
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainedAuditEntry {
    pub seq: u64,
    pub actor: String,
    pub action: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Default)]
pub struct HashChainedAuditLog {
    entries: Vec<ChainedAuditEntry>,
}

impl HashChainedAuditLog {
    pub fn append(&mut self, actor: impl Into<String>, action: impl Into<String>) -> &ChainedAuditEntry {
        let seq = (self.entries.len() as u64) + 1;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "genesis".into());
        let actor = actor.into();
        let action = action.into();
        let entry_hash = Self::compute_hash(seq, &actor, &action, &prev_hash);
        self.entries.push(ChainedAuditEntry {
            seq,
            actor,
            action,
            prev_hash,
            entry_hash,
        });
        &self.entries[self.entries.len() - 1]
    }

    pub fn verify_chain(&self) -> bool {
        let mut expected_prev = "genesis".to_string();
        for e in &self.entries {
            if e.prev_hash != expected_prev {
                return false;
            }
            if Self::compute_hash(e.seq, &e.actor, &e.action, &e.prev_hash) != e.entry_hash {
                return false;
            }
            expected_prev = e.entry_hash.clone();
        }
        true
    }

    fn compute_hash(seq: u64, actor: &str, action: &str, prev_hash: &str) -> String {
        let mut h = Sha256::new();
        h.update(seq.to_be_bytes());
        h.update(actor.as_bytes());
        h.update(b"|");
        h.update(action.as_bytes());
        h.update(b"|");
        h.update(prev_hash.as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

// #190 Connected Device Session Registry & Remote Revocation
#[derive(Debug, Default)]
pub struct DeviceSessionRegistry {
    revoked_sessions: HashSet<Uuid>,
}

impl DeviceSessionRegistry {
    pub fn revoke(&mut self, session_id: Uuid) {
        self.revoked_sessions.insert(session_id);
    }

    pub fn is_revoked(&self, session_id: &Uuid) -> bool {
        self.revoked_sessions.contains(session_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collections_send_emergency_audit_and_revocation() {
        let owner = Uuid::new_v4();
        let member = Uuid::new_v4();
        let mut col = SharedCollection::new("Engineering", owner, "env-owner".into());
        col.member_envelopes.insert(member, "env-member".into());
        assert!(col.remove_member_and_rotate(&member));
        assert_eq!(col.key_version, 2);

        let now = Utc::now();
        let mut send = SendProRecord {
            id: Uuid::new_v4(),
            is_file: false,
            ciphertext_b64: "ct".into(),
            max_views: 1,
            current_views: 0,
            expires_at: now + Duration::hours(1),
            password_protected: true,
        };
        assert_eq!(send.consume_view(now).unwrap(), "ct");
        assert!(send.consume_view(now).is_err());

        let grant = EmergencyAccessGrant {
            grantor_id: owner,
            grantee_id: member,
            wait_hours: 24,
            status: EmergencyStatus::Requested {
                requested_at: now - Duration::hours(25),
            },
        };
        assert!(grant.can_auto_approve(now));

        let mut log = HashChainedAuditLog::default();
        log.append("alice", "collection.create");
        log.append("alice", "member.remove");
        assert!(log.verify_chain());

        let mut reg = DeviceSessionRegistry::default();
        let sid = Uuid::new_v4();
        reg.revoke(sid);
        assert!(reg.is_revoked(&sid));
    }
}

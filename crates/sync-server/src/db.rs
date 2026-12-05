use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub email: String,
    pub salt_b64: String,
    pub kdf_params_json: String,
    pub auth_verifier_b64: String,
    pub wrapped_vault_key_json: String,
    pub totp_secret_b32: Option<String>,
    pub totp_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSyncItem {
    pub id: String,
    pub revision: i64,
    pub updated_at: String,
    pub deleted: bool,
    pub encrypted_blob: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConflict {
    pub id: String,
    pub expected_revision: i64,
    pub server_item: StoredSyncItem,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnCredentialRecord {
    pub id: String,
    pub label: String,
    pub credential_id_b64: String,
    pub public_key_b64: String,
    pub sign_count: i64,
    pub created_at: String,
}

impl Database {
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                salt_b64 TEXT NOT NULL,
                kdf_params_json TEXT NOT NULL,
                auth_verifier_b64 TEXT NOT NULL,
                wrapped_vault_key_json TEXT NOT NULL,
                totp_secret_b32 TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS legacy_enrollments (
                user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                digest BLOB NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_totp (
                user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                secret_b32 TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vault_items (
                user_id TEXT NOT NULL,
                id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0,
                encrypted_blob TEXT NOT NULL,
                PRIMARY KEY (user_id, id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_vault_items_user_rev
                ON vault_items(user_id, revision);

            CREATE TABLE IF NOT EXISTS sync_changes (
                cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                item_id TEXT NOT NULL,
                UNIQUE (user_id, item_id),
                FOREIGN KEY (user_id, item_id) REFERENCES vault_items(user_id, id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_sync_changes_user_cursor ON sync_changes(user_id, cursor);

            INSERT INTO sync_changes (user_id, item_id)
            SELECT items.user_id, items.id FROM vault_items items
            WHERE NOT EXISTS (
                SELECT 1 FROM sync_changes
                WHERE user_id = items.user_id AND item_id = items.id
            )
            ORDER BY items.user_id, items.id;

            CREATE TABLE IF NOT EXISTS webauthn_credentials (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                label TEXT NOT NULL,
                credential_id_b64 TEXT UNIQUE NOT NULL,
                public_key_b64 TEXT NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS pangolin_sends (
                id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                remaining_views INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_devices (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS teams (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS emergency_access (
                id TEXT PRIMARY KEY,
                grantor_id TEXT NOT NULL,
                grantee_email TEXT NOT NULL,
                wait_hours INTEGER NOT NULL DEFAULT 48,
                status TEXT NOT NULL DEFAULT 'idle',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS team_members (
                team_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                added_at TEXT NOT NULL,
                PRIMARY KEY (team_id, user_email)
            );

            CREATE TABLE IF NOT EXISTS team_policies (
                team_id TEXT PRIMARY KEY,
                min_password_length INTEGER NOT NULL DEFAULT 12,
                require_2fa INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS team_audit_logs (
                id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                action TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            ",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn create_user(&self, user: &UserRecord, created_at: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO users (id, email, salt_b64, kdf_params_json, auth_verifier_b64, wrapped_vault_key_json, totp_secret_b32, totp_enabled, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                user.id,
                user.email,
                user.salt_b64,
                user.kdf_params_json,
                user.auth_verifier_b64,
                user.wrapped_vault_key_json,
                user.totp_secret_b32,
                user.totp_enabled as i64,
                created_at
            ],
        )?;
        Ok(())
    }

    pub fn issue_legacy_enrollment(&self, email: &str, digest: &[u8], expires: i64) -> rusqlite::Result<bool> {
        let affected = self.conn.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "INSERT INTO legacy_enrollments (user_id, digest, expires_at)
             SELECT id, ?2, ?3 FROM users WHERE email = ?1 AND auth_verifier_b64 NOT LIKE 'opaque-v1:%'
             ON CONFLICT(user_id) DO UPDATE SET digest = excluded.digest, expires_at = excluded.expires_at",
            params![email, digest, expires],
        )?;
        Ok(affected == 1)
    }

    pub(crate) fn enroll_legacy_user(
        &self, email: &str, digest: &[u8], record: &str, now: i64,
    ) -> rusqlite::Result<Option<String>> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let user_id: Option<String> = tx.query_row(
            "UPDATE users SET auth_verifier_b64 = ?3 WHERE email = ?1
             AND auth_verifier_b64 NOT LIKE 'opaque-v1:%'
             AND EXISTS (
                SELECT 1 FROM legacy_enrollments WHERE user_id = users.id AND digest = ?2 AND expires_at >= ?4
             )
             RETURNING id",
            params![email, digest, record, now],
            |row| row.get(0),
        ).optional()?;
        if let Some(id) = &user_id {
            tx.execute("DELETE FROM legacy_enrollments WHERE user_id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(user_id)
    }

    pub fn get_user_by_email(&self, email: &str) -> rusqlite::Result<Option<UserRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT id, email, salt_b64, kdf_params_json, auth_verifier_b64, wrapped_vault_key_json, totp_secret_b32, totp_enabled
             FROM users WHERE email = ?1",
            params![email],
            |row| {
                Ok(UserRecord {
                    id: row.get(0)?,
                    email: row.get(1)?,
                    salt_b64: row.get(2)?,
                    kdf_params_json: row.get(3)?,
                    auth_verifier_b64: row.get(4)?,
                    wrapped_vault_key_json: row.get(5)?,
                    totp_secret_b32: row.get(6)?,
                    totp_enabled: row.get::<_, i64>(7)? != 0,
                })
            },
        )
        .optional()
    }

    pub fn get_user_by_id(&self, id: &str) -> rusqlite::Result<Option<UserRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT id, email, salt_b64, kdf_params_json, auth_verifier_b64, wrapped_vault_key_json, totp_secret_b32, totp_enabled
             FROM users WHERE id = ?1",
            params![id],
            |row| {
                Ok(UserRecord {
                    id: row.get(0)?,
                    email: row.get(1)?,
                    salt_b64: row.get(2)?,
                    kdf_params_json: row.get(3)?,
                    auth_verifier_b64: row.get(4)?,
                    wrapped_vault_key_json: row.get(5)?,
                    totp_secret_b32: row.get(6)?,
                    totp_enabled: row.get::<_, i64>(7)? != 0,
                })
            },
        )
        .optional()
    }

    pub fn set_pending_totp(&self, user_id: &str, secret_b32: &str, expires_at: i64) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO pending_totp (user_id, secret_b32, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET secret_b32 = excluded.secret_b32, expires_at = excluded.expires_at",
            params![user_id, secret_b32, expires_at],
        )?;
        Ok(())
    }

    pub fn pending_totp(&self, user_id: &str, now: i64) -> rusqlite::Result<Option<String>> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner()).query_row(
            "SELECT secret_b32 FROM pending_totp WHERE user_id = ?1 AND expires_at >= ?2",
            params![user_id, now],
            |row| row.get(0),
        ).optional()
    }

    pub fn confirm_totp(&self, user: &UserRecord, secret: &str, now: i64) -> rusqlite::Result<bool> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let updated = tx.execute(
            "UPDATE users SET totp_secret_b32 = ?1, totp_enabled = 1
             WHERE id = ?2 AND totp_enabled = ?3 AND totp_secret_b32 IS ?4
             AND EXISTS (
                SELECT 1 FROM pending_totp WHERE user_id = ?2 AND secret_b32 = ?1 AND expires_at >= ?5
             )",
            params![secret, user.id, user.totp_enabled, user.totp_secret_b32, now],
        )? == 1;
        if updated {
            tx.execute("DELETE FROM pending_totp WHERE user_id = ?1", params![user.id])?;
        }
        tx.commit()?;
        Ok(updated)
    }

    pub fn pull_items(&self, user_id: &str, cursor: i64) -> rusqlite::Result<(Vec<StoredSyncItem>, i64)> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT items.id, items.revision, items.updated_at, items.deleted, items.encrypted_blob, changes.cursor
             FROM sync_changes changes
             JOIN vault_items items ON items.user_id = changes.user_id AND items.id = changes.item_id
             WHERE changes.user_id = ?1 AND changes.cursor > ?2 ORDER BY changes.cursor",
        )?;
        let rows = stmt.query_map(params![user_id, cursor], |row| {
            Ok((StoredSyncItem {
                id: row.get(0)?,
                revision: row.get(1)?,
                updated_at: row.get(2)?,
                deleted: row.get::<_, i64>(3)? != 0,
                encrypted_blob: row.get(4)?,
            }, row.get::<_, i64>(5)?))
        })?;
        let mut items = Vec::new();
        let mut next_cursor = cursor;
        for row in rows {
            let (item, sequence) = row?;
            items.push(item);
            next_cursor = sequence;
        }
        Ok((items, next_cursor))
    }

    pub fn push_items(
        &self,
        user_id: &str,
        items: &[StoredSyncItem],
    ) -> rusqlite::Result<(Vec<StoredSyncItem>, Vec<SyncConflict>)> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let mut accepted = Vec::new();
        let mut conflicts = Vec::new();

        for item in items {
            let existing = tx
                .query_row(
                    "SELECT id, revision, updated_at, deleted, encrypted_blob FROM vault_items WHERE user_id = ?1 AND id = ?2",
                    params![user_id, item.id],
                    |row| {
                        Ok(StoredSyncItem {
                            id: row.get(0)?,
                            revision: row.get(1)?,
                            updated_at: row.get(2)?,
                            deleted: row.get::<_, i64>(3)? != 0,
                            encrypted_blob: row.get(4)?,
                        })
                    },
                )
                .optional()?;

            match existing {
                None => {
                    tx.execute(
                        "INSERT INTO vault_items (user_id, id, revision, updated_at, deleted, encrypted_blob)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            user_id,
                            item.id,
                            item.revision,
                            item.updated_at,
                            item.deleted as i64,
                            item.encrypted_blob
                        ],
                    )?;
                    accepted.push(item.clone());
                }
                Some(server_item) => {
                    if item.revision <= server_item.revision {
                        conflicts.push(SyncConflict {
                            id: item.id.clone(),
                            expected_revision: server_item.revision.saturating_add(1),
                            server_item,
                        });
                    } else {
                        tx.execute(
                            "UPDATE vault_items SET revision = ?1, updated_at = ?2, deleted = ?3, encrypted_blob = ?4
                             WHERE user_id = ?5 AND id = ?6",
                            params![
                                item.revision,
                                item.updated_at,
                                item.deleted as i64,
                                item.encrypted_blob,
                                user_id,
                                item.id
                            ],
                        )?;
                        accepted.push(item.clone());
                    }
                }
            }
        }

        for item in &accepted {
            tx.execute(
                "INSERT OR REPLACE INTO sync_changes (user_id, item_id) VALUES (?1, ?2)",
                params![user_id, item.id],
            )?;
        }
        tx.commit()?;
        Ok((accepted, conflicts))
    }
}

impl Database {
    pub fn add_webauthn_credential(
        &self,
        id: &str,
        user_id: &str,
        label: &str,
        credential_id_b64: &str,
        public_key_b64: &str,
        created_at: &str,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO webauthn_credentials (id, user_id, label, credential_id_b64, public_key_b64, sign_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![id, user_id, label, credential_id_b64, public_key_b64, created_at],
        )?;
        Ok(())
    }

    pub fn list_webauthn_credentials(
        &self,
        user_id: &str,
    ) -> rusqlite::Result<Vec<WebAuthnCredentialRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, label, credential_id_b64, public_key_b64, sign_count, created_at
             FROM webauthn_credentials WHERE user_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![user_id], |row| {
                Ok(WebAuthnCredentialRecord {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    credential_id_b64: row.get(2)?,
                    public_key_b64: row.get(3)?,
                    sign_count: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendRecord {
    pub id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub expires_at: i64,
    pub remaining_views: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub device_name: String,
    pub platform: String,
    pub last_seen: String,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamRecord {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyRecord {
    pub id: String,
    pub grantee_email: String,
    pub wait_hours: i64,
    pub status: String,
    pub created_at: String,
}

impl Database {
    pub fn create_send(
        &self,
        id: &str,
        owner_id: &str,
        nonce_b64: &str,
        ciphertext_b64: &str,
        expires_at: i64,
        max_views: i64,
        created_at: &str,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO pangolin_sends (id, owner_id, nonce_b64, ciphertext_b64, expires_at, remaining_views, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, owner_id, nonce_b64, ciphertext_b64, expires_at, max_views, created_at],
        )?;
        Ok(())
    }

    pub fn consume_send(&self, id: &str, now_ts: i64) -> rusqlite::Result<Option<SendRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let rec: Option<SendRecord> = conn
            .query_row(
                "SELECT id, nonce_b64, ciphertext_b64, expires_at, remaining_views
                 FROM pangolin_sends WHERE id = ?1 AND expires_at > ?2 AND remaining_views > 0",
                params![id, now_ts],
                |row| {
                    Ok(SendRecord {
                        id: row.get(0)?,
                        nonce_b64: row.get(1)?,
                        ciphertext_b64: row.get(2)?,
                        expires_at: row.get(3)?,
                        remaining_views: row.get(4)?,
                    })
                },
            )
            .optional()?;
        if rec.is_some() {
            conn.execute(
                "UPDATE pangolin_sends SET remaining_views = remaining_views - 1 WHERE id = ?1",
                params![id],
            )?;
        }
        Ok(rec)
    }

    pub fn register_device(
        &self,
        id: &str,
        user_id: &str,
        device_name: &str,
        platform: &str,
        last_seen: &str,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO user_devices (id, user_id, device_name, platform, last_seen, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![id, user_id, device_name, platform, last_seen],
        )?;
        Ok(())
    }

    pub fn list_devices(&self, user_id: &str) -> rusqlite::Result<Vec<DeviceRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, device_name, platform, last_seen, revoked FROM user_devices WHERE user_id = ?1",
        )?;
        let rows = stmt
            .query_map(params![user_id], |row| {
                Ok(DeviceRecord {
                    id: row.get(0)?,
                    device_name: row.get(1)?,
                    platform: row.get(2)?,
                    last_seen: row.get(3)?,
                    revoked: row.get::<_, i64>(4)? != 0,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn create_team(&self, id: &str, name: &str, owner_id: &str, created_at: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO teams (id, name, owner_id, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, owner_id, created_at],
        )?;
        Ok(())
    }

    pub fn list_teams(&self, owner_id: &str) -> rusqlite::Result<Vec<TeamRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT id, name, owner_id, created_at FROM teams WHERE owner_id = ?1")?;
        let rows = stmt
            .query_map(params![owner_id], |row| {
                Ok(TeamRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    owner_id: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn add_emergency_access(
        &self,
        id: &str,
        grantor_id: &str,
        grantee_email: &str,
        wait_hours: i64,
        created_at: &str,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO emergency_access (id, grantor_id, grantee_email, wait_hours, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'idle', ?5)",
            params![id, grantor_id, grantee_email, wait_hours, created_at],
        )?;
        Ok(())
    }

    pub fn list_emergency_access(&self, grantor_id: &str) -> rusqlite::Result<Vec<EmergencyRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, grantee_email, wait_hours, status, created_at FROM emergency_access WHERE grantor_id = ?1",
        )?;
        let rows = stmt
            .query_map(params![grantor_id], |row| {
                Ok(EmergencyRecord {
                    id: row.get(0)?,
                    grantee_email: row.get(1)?,
                    wait_hours: row.get(2)?,
                    status: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

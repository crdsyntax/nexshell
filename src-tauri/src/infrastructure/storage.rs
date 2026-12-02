use crate::error::{AppError, AppResult};
use crate::models::{
    ConnectionProfile, ExecutionLog, LogChainVerification, LogFilter, NewExecutionLog,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[allow(clippy::too_many_arguments)]
pub fn compute_record_hash(
    prev_hash: &str,
    timestamp: i64,
    profile_id: Option<&str>,
    category: &str,
    action: &str,
    target: Option<&str>,
    command: Option<&str>,
    status: &str,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    output: Option<&str>,
    error: Option<&str>,
    metadata_json: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(timestamp.to_string().as_bytes());
    hasher.update(b"\n");
    hasher.update(profile_id.unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(category.as_bytes());
    hasher.update(b"\n");
    hasher.update(action.as_bytes());
    hasher.update(b"\n");
    hasher.update(target.unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(command.unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(status.as_bytes());
    hasher.update(b"\n");
    hasher.update(
        exit_code
            .map(|v| v.to_string())
            .unwrap_or_default()
            .as_bytes(),
    );
    hasher.update(b"\n");
    hasher.update(
        duration_ms
            .map(|v| v.to_string())
            .unwrap_or_default()
            .as_bytes(),
    );
    hasher.update(b"\n");
    hasher.update(output.unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(error.unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(metadata_json.unwrap_or("").as_bytes());

    let result = hasher.finalize();
    result.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn sign_hash(key: &[u8; 32], hash_str: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC supports 32-byte key");
    mac.update(hash_str.as_bytes());
    let result = mac.finalize().into_bytes();
    result.iter().map(|b| format!("{:02x}", b)).collect()
}

fn load_or_generate_signing_key(db_path: &Path) -> [u8; 32] {
    let key_path = if let Some(parent) = db_path.parent() {
        parent.join(".forensic_signing_key")
    } else {
        PathBuf::from(".forensic_signing_key")
    };

    if let Ok(bytes) = std::fs::read(&key_path) {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return key;
        }
    }

    let mut key = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
    if let Err(e) = std::fs::write(&key_path, key) {
        tracing::warn!(
            "Failed to persist forensic signing key to {}: {}",
            key_path.display(),
            e
        );
    }
    restrict_database_permissions(&key_path);
    key
}

const SCHEMA_VERSION: i64 = 1;
const DEFAULT_LOG_RETENTION: u32 = 10_000;

/// Checkpoints a closed database file (`-wal` into the main file) before it is
/// hashed, backed up or replaced at startup.
pub fn checkpoint_database_file(path: &Path) -> AppResult<()> {
    if !path.exists() {
        return Ok(());
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(())
}

#[derive(Debug, Deserialize)]
struct LegacyStoreFile {
    #[serde(default)]
    profiles: Vec<LegacyStoredProfile>,
    #[serde(default)]
    known_hosts: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct LegacyStoredProfile {
    #[serde(flatten)]
    profile: ConnectionProfile,
    #[serde(default)]
    secret_blob: Option<String>,
}

pub struct Storage {
    path: PathBuf,
    conn: Mutex<Connection>,
    signing_key: [u8; 32],
    write_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Storage {
    pub fn open(path: &Path, legacy_json: Option<&Path>) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let signing_key = load_or_generate_signing_key(path);

        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;",
        )?;

        let storage = Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
            signing_key,
            write_hook: Mutex::new(None),
        };
        storage.init_schema()?;
        restrict_database_permissions(path);

        if let Some(legacy) = legacy_json {
            storage.migrate_legacy(legacy)?;
        }
        restrict_database_permissions(path);

        if let Err(error) = storage.prune_logs(DEFAULT_LOG_RETENTION) {
            tracing::warn!(target: "twoshell::storage", "log pruning failed: {}", error);
        }
        Ok(storage)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Registers a non-blocking notification fired after every committed write.
    /// Cloud auto-sync uses it to debounce uploads.
    pub fn set_write_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.write_hook.lock() {
            *slot = Some(hook);
        }
    }

    fn notify_write(&self) {
        if let Ok(slot) = self.write_hook.lock() {
            if let Some(hook) = slot.as_ref() {
                hook();
            }
        }
    }

    /// Consistent copy of the live database (`VACUUM INTO`), safe while WAL is
    /// active. The caller owns `target` and must not exist beforehand.
    pub fn snapshot_to(&self, target: &Path) -> AppResult<()> {
        if target.exists() {
            return Err(AppError::Storage(format!(
                "snapshot target {} already exists",
                target.display()
            )));
        }
        let conn = self.lock()?;
        conn.execute("VACUUM INTO ?1", params![target.to_string_lossy()])?;
        drop(conn);
        restrict_database_permissions(target);
        Ok(())
    }

    /// Replaces the live database file with `staged` (a validated snapshot),
    /// checkpointing and keeping a `*.pre-pull-<epoch>` backup. The pooled
    /// connection is reopened against the new file.
    pub fn replace_database(&self, staged: &Path) -> AppResult<Option<PathBuf>> {
        let mut conn = self.lock()?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

        let backup = if self.path.exists() {
            let epoch = Utc::now().timestamp();
            let name = self
                .path
                .file_name()
                .map(|value| value.to_string_lossy().to_string())
                .unwrap_or_else(|| "nexshell.db".to_string());
            let backup = self.path.with_file_name(format!("{name}.pre-pull-{epoch}"));
            std::fs::copy(&self.path, &backup).map_err(|error| {
                AppError::Storage(format!(
                    "cannot back up the local database to {}: {error}",
                    backup.display()
                ))
            })?;
            restrict_database_permissions(&backup);
            Some(backup)
        } else {
            None
        };

        let placeholder = Connection::open_in_memory()?;
        let old = std::mem::replace(&mut *conn, placeholder);
        drop(old);
        remove_sidecars(&self.path);

        if let Err(error) = std::fs::copy(staged, &self.path) {
            let _ = reopen_connection(&self.path, &mut conn);
            return Err(AppError::Storage(format!(
                "cannot install the downloaded snapshot: {error}"
            )));
        }
        restrict_database_permissions(&self.path);

        if let Err(error) = reopen_connection(&self.path, &mut conn) {
            return Err(AppError::Storage(format!(
                "the downloaded snapshot cannot be opened: {error}"
            )));
        }
        Ok(backup)
    }

    /// True when the database holds user data (profiles, hosts, audits or
    /// execution logs). Used to refuse a pull that would discard local work.
    pub fn has_user_data(&self) -> AppResult<bool> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT
                (SELECT COUNT(*) FROM profiles)
              + (SELECT COUNT(*) FROM known_hosts)
              + (SELECT COUNT(*) FROM security_audits)
              + (SELECT COUNT(*) FROM execution_logs)",
            [],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    fn init_schema(&self) -> AppResult<()> {
        let conn = self.lock()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS profiles (
                id          TEXT PRIMARY KEY,
                config_json TEXT NOT NULL,
                secret_blob TEXT,
                created_at  INTEGER NOT NULL DEFAULT 0,
                updated_at  INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS known_hosts (
                host        TEXT NOT NULL,
                port        INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                first_seen  INTEGER NOT NULL,
                last_seen   INTEGER NOT NULL,
                PRIMARY KEY (host, port)
            );

            CREATE TABLE IF NOT EXISTS execution_logs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp     INTEGER NOT NULL,
                profile_id    TEXT,
                profile_name  TEXT,
                category      TEXT NOT NULL,
                action        TEXT NOT NULL,
                target        TEXT,
                command       TEXT,
                status        TEXT NOT NULL,
                exit_code     INTEGER,
                duration_ms   INTEGER,
                output        TEXT,
                error         TEXT,
                metadata_json TEXT,
                prev_hash     TEXT NOT NULL DEFAULT '',
                record_hash   TEXT NOT NULL DEFAULT '',
                signature     TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_logs_id ON execution_logs (id DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_profile ON execution_logs (profile_id, id DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_category ON execution_logs (category, id DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_status ON execution_logs (status, id DESC);

            CREATE TABLE IF NOT EXISTS security_audits (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    INTEGER NOT NULL,
                profile_id   TEXT NOT NULL,
                profile_name TEXT NOT NULL,
                score        INTEGER NOT NULL,
                critical     INTEGER NOT NULL,
                high         INTEGER NOT NULL,
                medium       INTEGER NOT NULL,
                low          INTEGER NOT NULL,
                findings     INTEGER NOT NULL,
                report_json  TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_security_profile ON security_audits (profile_id, id DESC);

            CREATE TABLE IF NOT EXISTS cron_backups (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    INTEGER NOT NULL,
                profile_id   TEXT NOT NULL,
                profile_name TEXT NOT NULL,
                source       TEXT NOT NULL,
                backup_path  TEXT NOT NULL,
                removed      INTEGER NOT NULL,
                entries_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cron_backups_profile ON cron_backups (profile_id, id DESC);",
        )?;
        let _ = conn.execute(
            "ALTER TABLE execution_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE execution_logs ADD COLUMN record_hash TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE execution_logs ADD COLUMN signature TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_logs_record_hash ON execution_logs (record_hash)",
            [],
        );
        let _ = conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_logs_prev_hash ON execution_logs (prev_hash)",
            [],
        );
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(())
    }

    fn migrate_legacy(&self, legacy_path: &Path) -> AppResult<()> {
        if !legacy_path.exists() {
            return Ok(());
        }

        let profile_count: i64 = {
            let conn = self.lock()?;
            conn.query_row("SELECT COUNT(*) FROM profiles", [], |row| row.get(0))?
        };
        if profile_count > 0 {
            tracing::info!(
                target: "twoshell::storage",
                "legacy JSON found at {}, but the SQLite database already has profiles; leaving it untouched",
                legacy_path.display()
            );
            return Ok(());
        }

        let raw = std::fs::read_to_string(legacy_path)?;
        let legacy: LegacyStoreFile = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => {
                tracing::error!(
                    target: "twoshell::storage",
                    "cannot parse legacy JSON {}: {}; SQLite starts empty and the legacy file is kept",
                    legacy_path.display(),
                    error
                );
                return Ok(());
            }
        };

        let now = Utc::now().timestamp();
        let mut conn = self.lock()?;
        let transaction = conn.transaction()?;
        for item in &legacy.profiles {
            let created_at = if item.profile.created_at > 0 {
                item.profile.created_at
            } else {
                now
            };
            let updated_at = if item.profile.updated_at > 0 {
                item.profile.updated_at
            } else {
                now
            };
            let config_json = serde_json::to_string(&item.profile)?;
            transaction.execute(
                "INSERT OR IGNORE INTO profiles (id, config_json, secret_blob, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    item.profile.id,
                    config_json,
                    item.secret_blob,
                    created_at,
                    updated_at
                ],
            )?;
        }
        for (endpoint, fingerprint) in &legacy.known_hosts {
            if let Some((host, port)) = endpoint.rsplit_once(':') {
                if let Ok(port) = port.parse::<u16>() {
                    transaction.execute(
                        "INSERT OR IGNORE INTO known_hosts (host, port, fingerprint, first_seen, last_seen)
                         VALUES (?1, ?2, ?3, ?4, ?4)",
                        params![host, port, fingerprint, now],
                    )?;
                }
            }
        }
        transaction.commit()?;
        drop(conn);

        let backup = legacy_path.with_extension("json.migrated");
        if let Err(error) = std::fs::rename(legacy_path, &backup) {
            tracing::warn!(
                target: "twoshell::storage",
                "migrated legacy JSON but could not rename it to {}: {}",
                backup.display(),
                error
            );
        }

        tracing::info!(
            target: "twoshell::storage",
            "migrated {} profiles and {} known hosts from {} into SQLite",
            legacy.profiles.len(),
            legacy.known_hosts.len(),
            legacy_path.display()
        );
        Ok(())
    }

    pub fn list_stored(&self) -> Vec<(ConnectionProfile, Option<String>)> {
        let Ok(conn) = self.lock() else {
            return Vec::new();
        };
        let Ok(mut statement) = conn.prepare(
            "SELECT config_json, secret_blob FROM profiles ORDER BY updated_at DESC, created_at DESC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| {
            let (config_json, secret_blob) = row.ok()?;
            match serde_json::from_str::<ConnectionProfile>(&config_json) {
                Ok(profile) => Some((profile, secret_blob)),
                Err(error) => {
                    tracing::error!(target: "twoshell::storage", "corrupt profile row: {}", error);
                    None
                }
            }
        })
        .collect()
    }

    pub fn get_stored(&self, id: &str) -> Option<(ConnectionProfile, Option<String>)> {
        let conn = self.lock().ok()?;
        let row = conn
            .query_row(
                "SELECT config_json, secret_blob FROM profiles WHERE id = ?1",
                params![id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .ok()??;

        let profile = serde_json::from_str::<ConnectionProfile>(&row.0).ok()?;
        Some((profile, row.1))
    }

    pub fn upsert(
        &self,
        mut profile: ConnectionProfile,
        secret_blob: Option<String>,
    ) -> AppResult<()> {
        let now = Utc::now().timestamp();
        if profile.created_at <= 0 {
            profile.created_at = now;
        }
        if profile.updated_at <= 0 {
            profile.updated_at = now;
        }

        let config_json = serde_json::to_string(&profile)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO profiles (id, config_json, secret_blob, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                config_json = excluded.config_json,
                secret_blob = excluded.secret_blob,
                updated_at = excluded.updated_at",
            params![
                profile.id,
                config_json,
                secret_blob,
                profile.created_at,
                profile.updated_at
            ],
        )?;
        drop(conn);
        restrict_database_permissions(&self.path);
        self.notify_write();
        Ok(())
    }

    pub fn delete(&self, id: &str) -> AppResult<bool> {
        let conn = self.lock()?;
        let changed = conn.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
        drop(conn);
        restrict_database_permissions(&self.path);
        self.notify_write();
        Ok(changed > 0)
    }

    pub fn known_host(&self, host: &str, port: u16) -> Option<String> {
        let conn = self.lock().ok()?;
        conn.query_row(
            "SELECT fingerprint FROM known_hosts WHERE host = ?1 AND port = ?2",
            params![host, port],
            |row| row.get(0),
        )
        .optional()
        .ok()?
    }

    pub fn remember_host(&self, host: &str, port: u16, fingerprint: &str) -> AppResult<()> {
        let now = Utc::now().timestamp();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO known_hosts (host, port, fingerprint, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(host, port) DO UPDATE SET
                fingerprint = excluded.fingerprint,
                last_seen = excluded.last_seen",
            params![host, port, fingerprint, now],
        )?;
        drop(conn);
        restrict_database_permissions(&self.path);
        self.notify_write();
        Ok(())
    }

    pub fn signing_key(&self) -> &[u8; 32] {
        &self.signing_key
    }

    pub fn insert_log(&self, log: &NewExecutionLog) -> AppResult<i64> {
        let conn = self.lock()?;

        let prev_hash: String = conn
            .query_row(
                "SELECT record_hash FROM execution_logs WHERE record_hash != '' ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| GENESIS_HASH.to_string());

        let record_hash = compute_record_hash(
            &prev_hash,
            log.timestamp,
            log.profile_id.as_deref(),
            &log.category,
            &log.action,
            log.target.as_deref(),
            log.command.as_deref(),
            &log.status,
            log.exit_code,
            log.duration_ms,
            log.output.as_deref(),
            log.error.as_deref(),
            log.metadata_json.as_deref(),
        );

        let signature = sign_hash(&self.signing_key, &record_hash);

        conn.execute(
            "INSERT INTO execution_logs
                (timestamp, profile_id, profile_name, category, action, target, command,
                 status, exit_code, duration_ms, output, error, metadata_json,
                 prev_hash, record_hash, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                log.timestamp,
                log.profile_id,
                log.profile_name,
                log.category,
                log.action,
                log.target,
                log.command,
                log.status,
                log.exit_code,
                log.duration_ms.map(|value| value as i64),
                log.output,
                log.error,
                log.metadata_json,
                prev_hash,
                record_hash,
                signature
            ],
        )?;
        let id = conn.last_insert_rowid();
        drop(conn);
        restrict_database_permissions(&self.path);
        self.notify_write();
        Ok(id)
    }

    pub fn list_logs(&self, filter: &LogFilter) -> AppResult<Vec<ExecutionLog>> {
        let limit = filter.limit.clamp(1, 1_000) as i64;
        let offset = filter.offset as i64;
        let search = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| format!("%{value}%"));

        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, timestamp, profile_id, profile_name, category, action, target,
                    command, status, exit_code, duration_ms, output, error, metadata_json,
                    prev_hash, record_hash, signature
             FROM execution_logs
             WHERE (?1 IS NULL OR profile_id = ?1)
               AND (?2 IS NULL OR category = ?2)
               AND (?3 IS NULL OR status = ?3)
               AND (?4 IS NULL OR command LIKE ?4 OR target LIKE ?4 OR profile_name LIKE ?4)
             ORDER BY id DESC
             LIMIT ?5 OFFSET ?6",
        )?;

        let rows = statement.query_map(
            params![
                filter.profile_id.as_deref(),
                filter.category.as_deref(),
                filter.status.as_deref(),
                search.as_deref(),
                limit,
                offset
            ],
            |row| {
                let metadata_json: Option<String> = row.get(13)?;
                Ok(ExecutionLog {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    profile_id: row.get(2)?,
                    profile_name: row.get(3)?,
                    category: row.get(4)?,
                    action: row.get(5)?,
                    target: row.get(6)?,
                    command: row.get(7)?,
                    status: row.get(8)?,
                    exit_code: row.get(9)?,
                    duration_ms: row.get::<_, Option<i64>>(10)?.map(|value| value as u64),
                    output: row.get(11)?,
                    error: row.get(12)?,
                    metadata: metadata_json.and_then(|raw| serde_json::from_str(&raw).ok()),
                    prev_hash: row.get::<_, Option<String>>(14)?.unwrap_or_default(),
                    record_hash: row.get::<_, Option<String>>(15)?.unwrap_or_default(),
                    signature: row.get::<_, Option<String>>(16)?.unwrap_or_default(),
                })
            },
        )?;

        let mut logs = Vec::new();
        for row in rows {
            logs.push(row?);
        }
        Ok(logs)
    }

    pub fn verify_log_chain(&self) -> AppResult<LogChainVerification> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, profile_id, category, action, target, command,
                    status, exit_code, duration_ms, output, error, metadata_json,
                    prev_hash, record_hash, signature
             FROM execution_logs
             WHERE record_hash != ''
             ORDER BY id ASC",
        )?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut first_hash = String::new();
        let mut latest_hash = String::new();
        let mut verified_count: u64 = 0;

        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let timestamp: i64 = row.get(1)?;
            let profile_id: Option<String> = row.get(2)?;
            let category: String = row.get(3)?;
            let action: String = row.get(4)?;
            let target: Option<String> = row.get(5)?;
            let command: Option<String> = row.get(6)?;
            let status: String = row.get(7)?;
            let exit_code: Option<i32> = row.get(8)?;
            let duration_ms: Option<u64> = row.get::<_, Option<i64>>(9)?.map(|v| v as u64);
            let output: Option<String> = row.get(10)?;
            let error: Option<String> = row.get(11)?;
            let metadata_json: Option<String> = row.get(12)?;
            let prev_hash: String = row.get(13)?;
            let record_hash: String = row.get(14)?;
            let signature: String = row.get(15)?;

            if verified_count == 0 {
                first_hash = record_hash.clone();
            }

            // 1. Verify hash chain continuity
            if prev_hash != expected_prev {
                return Ok(LogChainVerification {
                    valid: false,
                    total_records: verified_count + 1,
                    verified_records: verified_count,
                    broken_at_id: Some(id),
                    first_hash,
                    latest_hash: record_hash,
                    failure_reason: Some(format!(
                        "Chain continuity broken at record #{id}: prev_hash does not match preceding record_hash"
                    )),
                });
            }

            // 2. Verify record payload digest integrity
            let computed_hash = compute_record_hash(
                &prev_hash,
                timestamp,
                profile_id.as_deref(),
                &category,
                &action,
                target.as_deref(),
                command.as_deref(),
                &status,
                exit_code,
                duration_ms,
                output.as_deref(),
                error.as_deref(),
                metadata_json.as_deref(),
            );

            if record_hash != computed_hash {
                return Ok(LogChainVerification {
                    valid: false,
                    total_records: verified_count + 1,
                    verified_records: verified_count,
                    broken_at_id: Some(id),
                    first_hash,
                    latest_hash: record_hash,
                    failure_reason: Some(format!(
                        "Payload integrity violation at record #{id}: recorded digest differs from recomputed payload hash"
                    )),
                });
            }

            // 3. Verify cryptographic digital signature (HMAC-SHA256)
            let expected_sig = sign_hash(&self.signing_key, &record_hash);
            if signature != expected_sig {
                return Ok(LogChainVerification {
                    valid: false,
                    total_records: verified_count + 1,
                    verified_records: verified_count,
                    broken_at_id: Some(id),
                    first_hash,
                    latest_hash: record_hash,
                    failure_reason: Some(format!(
                        "Cryptographic signature mismatch at record #{id}: signature was not generated by local authority"
                    )),
                });
            }

            expected_prev = record_hash.clone();
            latest_hash = record_hash;
            verified_count += 1;
        }

        Ok(LogChainVerification {
            valid: true,
            total_records: verified_count,
            verified_records: verified_count,
            broken_at_id: None,
            first_hash,
            latest_hash,
            failure_reason: None,
        })
    }

    pub fn insert_cron_backup(
        &self,
        profile_id: &str,
        profile_name: &str,
        source: &str,
        backup_path: &str,
        entries: &[String],
    ) -> AppResult<i64> {
        let json = serde_json::to_string(entries)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO cron_backups
                (timestamp, profile_id, profile_name, source, backup_path, removed, entries_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                chrono::Utc::now().timestamp(),
                profile_id,
                profile_name,
                source,
                backup_path,
                entries.len() as u32,
                json
            ],
        )?;
        let id = conn.last_insert_rowid();
        drop(conn);
        self.notify_write();
        Ok(id)
    }

    pub fn list_cron_backups(
        &self,
        profile_id: Option<&str>,
        limit: u32,
    ) -> AppResult<Vec<crate::models::CronBackupSummary>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, timestamp, profile_id, profile_name, source, backup_path, removed, entries_json
             FROM cron_backups
             WHERE (?1 IS NULL OR profile_id = ?1)
             ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![profile_id, limit.clamp(1, 200) as i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, u32>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        let mut backups = Vec::new();
        for row in rows {
            let (id, timestamp, profile_id, profile_name, source, backup_path, removed, json) =
                row?;
            backups.push(crate::models::CronBackupSummary {
                id,
                timestamp,
                profile_id,
                profile_name,
                source,
                backup_path,
                removed,
                entries: serde_json::from_str(&json).unwrap_or_default(),
            });
        }
        Ok(backups)
    }

    pub fn get_cron_backup(&self, id: i64) -> AppResult<Option<crate::models::CronBackupSummary>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT id, timestamp, profile_id, profile_name, source, backup_path, removed, entries_json
                 FROM cron_backups WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, u32>(6)?,
                        row.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, timestamp, profile_id, profile_name, source, backup_path, removed, json)) =
            row
        else {
            return Ok(None);
        };
        Ok(Some(crate::models::CronBackupSummary {
            id,
            timestamp,
            profile_id,
            profile_name,
            source,
            backup_path,
            removed,
            entries: serde_json::from_str(&json).unwrap_or_default(),
        }))
    }

    pub fn insert_security_audit(&self, report: &crate::models::SecurityReport) -> AppResult<i64> {
        let json = serde_json::to_string(report)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO security_audits
                (timestamp, profile_id, profile_name, score, critical, high, medium, low, findings, report_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                report.timestamp,
                report.profile_id,
                report.profile_name,
                report.score,
                report.summary.critical,
                report.summary.high,
                report.summary.medium,
                report.summary.low,
                report.findings.len() as u32,
                json
            ],
        )?;
        let id = conn.last_insert_rowid();
        drop(conn);
        restrict_database_permissions(&self.path);
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM security_audits WHERE id NOT IN (SELECT id FROM security_audits ORDER BY id DESC LIMIT 100)",
            [],
        )?;
        drop(conn);
        self.notify_write();
        Ok(id)
    }

    pub fn list_security_audits(
        &self,
        profile_id: Option<&str>,
        limit: u32,
    ) -> AppResult<Vec<crate::models::SecurityAuditSummary>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, timestamp, profile_id, profile_name, score, critical, high, medium, low, findings
             FROM security_audits
             WHERE (?1 IS NULL OR profile_id = ?1)
             ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![profile_id, limit.clamp(1, 100) as i64], |row| {
            Ok(crate::models::SecurityAuditSummary {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                profile_id: row.get(2)?,
                profile_name: row.get(3)?,
                score: row.get(4)?,
                critical: row.get(5)?,
                high: row.get(6)?,
                medium: row.get(7)?,
                low: row.get(8)?,
                findings: row.get(9)?,
            })
        })?;
        let mut audits = Vec::new();
        for row in rows {
            audits.push(row?);
        }
        Ok(audits)
    }

    pub fn get_security_audit(&self, id: i64) -> AppResult<Option<crate::models::SecurityReport>> {
        let conn = self.lock()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT report_json FROM security_audits WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(json.and_then(|raw| {
            serde_json::from_str::<crate::models::SecurityReport>(&raw)
                .ok()
                .map(|mut report| {
                    report.id = Some(id);
                    report
                })
        }))
    }

    pub fn clear_logs(&self, profile_id: Option<&str>) -> AppResult<usize> {
        let conn = self.lock()?;
        let changed = if let Some(profile_id) = profile_id {
            conn.execute(
                "DELETE FROM execution_logs WHERE profile_id = ?1",
                params![profile_id],
            )?
        } else {
            conn.execute("DELETE FROM execution_logs", [])?
        };
        drop(conn);
        restrict_database_permissions(&self.path);
        self.notify_write();
        Ok(changed)
    }

    pub fn prune_logs(&self, keep: u32) -> AppResult<usize> {
        let keep = keep.max(100) as i64;
        let conn = self.lock()?;
        let changed = conn.execute(
            "DELETE FROM execution_logs
             WHERE id NOT IN (SELECT id FROM execution_logs ORDER BY id DESC LIMIT ?1)",
            params![keep],
        )?;
        drop(conn);
        restrict_database_permissions(&self.path);
        self.notify_write();
        Ok(changed)
    }

    fn lock(&self) -> AppResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| AppError::Storage("SQLite connection lock poisoned".into()))
    }
}

fn remove_sidecars(path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", path.to_string_lossy()));
        let _ = std::fs::remove_file(sidecar);
    }
}

fn reopen_connection(path: &Path, slot: &mut Connection) -> AppResult<()> {
    let fresh = Connection::open(path)?;
    fresh.busy_timeout(Duration::from_secs(5))?;
    fresh.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;",
    )?;
    *slot = fresh;
    Ok(())
}

#[cfg(unix)]
fn restrict_database_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut candidates = vec![path.to_path_buf()];
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        candidates.push(PathBuf::from(sidecar));
    }

    for candidate in candidates {
        if let Ok(metadata) = std::fs::metadata(&candidate) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            let _ = std::fs::set_permissions(&candidate, permissions);
        }
    }
}

#[cfg(not(unix))]
fn restrict_database_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_storage(dir: &tempfile::TempDir) -> Storage {
        Storage::open(&dir.path().join("nexshell.db"), None).unwrap()
    }

    #[test]
    fn migrates_legacy_execution_logs_table_without_hash_columns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.sqlite");

        // Create legacy DB with execution_logs lacking hash columns
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE profiles (id TEXT PRIMARY KEY, config_json TEXT NOT NULL);
                 CREATE TABLE execution_logs (
                     id            INTEGER PRIMARY KEY AUTOINCREMENT,
                     timestamp     INTEGER NOT NULL,
                     profile_id    TEXT,
                     profile_name  TEXT,
                     category      TEXT NOT NULL,
                     action        TEXT NOT NULL,
                     target        TEXT,
                     command       TEXT,
                     status        TEXT NOT NULL,
                     exit_code     INTEGER,
                     duration_ms   INTEGER,
                     output        TEXT,
                     error         TEXT,
                     metadata_json TEXT
                 );",
            )
            .unwrap();
        }

        // Opening with Storage::open must migrate columns and indexes smoothly
        let storage = Storage::open(&path, None).unwrap();
        let log = NewExecutionLog {
            timestamp: 100,
            profile_id: Some("p1".into()),
            profile_name: Some("test".into()),
            category: "service".into(),
            action: "exec".into(),
            target: None,
            command: Some("ls".into()),
            status: "success".into(),
            exit_code: Some(0),
            duration_ms: Some(5),
            output: Some("ok".into()),
            error: None,
            metadata_json: None,
        };
        let id = storage.insert_log(&log).unwrap();
        assert!(id > 0);

        let report = storage.verify_log_chain().unwrap();
        assert!(report.valid);
        assert_eq!(report.verified_records, 1);
    }

    #[test]
    fn persists_profiles_and_host_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let storage = Storage::open(&path, None).unwrap();

        let profile = ConnectionProfile {
            id: "abc".into(),
            name: "prod".into(),
            host: "10.0.0.1".into(),
            ..Default::default()
        };
        storage.upsert(profile, Some("blob".into())).unwrap();
        storage.remember_host("10.0.0.1", 22, "SHA256:xyz").unwrap();

        let reopened = Storage::open(&path, None).unwrap();
        let (restored, blob) = reopened.get_stored("abc").unwrap();
        assert_eq!(restored.name, "prod");
        assert_eq!(blob.as_deref(), Some("blob"));
        assert_eq!(
            reopened.known_host("10.0.0.1", 22).as_deref(),
            Some("SHA256:xyz")
        );
    }

    #[test]
    fn snapshots_and_restores_the_live_database() {
        let dir = tempfile::tempdir().unwrap();
        let storage = test_storage(&dir);
        let profile = ConnectionProfile {
            id: "abc".into(),
            name: "prod".into(),
            host: "10.0.0.1".into(),
            ..Default::default()
        };
        storage.upsert(profile, None).unwrap();

        let staging = tempfile::tempdir_in(dir.path()).unwrap();
        let snapshot = staging.path().join("snapshot.db");
        storage.snapshot_to(&snapshot).unwrap();
        assert!(crate::infrastructure::cloud::validate_snapshot_file(&snapshot).is_ok());

        storage.delete("abc").unwrap();
        assert!(storage.list_stored().is_empty());

        let backup = storage
            .replace_database(&snapshot)
            .unwrap()
            .expect("pre-pull backup");
        assert!(backup.exists());
        assert_eq!(storage.list_stored().len(), 1);

        // The connection was reopened against the replacement file.
        storage.remember_host("10.0.0.1", 22, "SHA256:abc").unwrap();
        assert!(storage.known_host("10.0.0.1", 22).is_some());
        assert!(storage.has_user_data().unwrap());
    }

    #[test]
    fn plaintext_secrets_are_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let storage = test_storage(&dir);
        let profile = ConnectionProfile {
            id: "abc".into(),
            password: Some("hunter2".into()),
            ..Default::default()
        };
        storage.upsert(profile, None).unwrap();
        let raw = std::fs::read(dir.path().join("nexshell.db")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("hunter2"));
    }

    #[test]
    fn migrates_legacy_json_once() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("nexshell.json");
        std::fs::write(
            &legacy,
            r#"{
              "profiles": [
                {
                  "id": "legacy-1",
                  "name": "legacy host",
                  "host": "192.0.2.10",
                  "port": 22,
                  "username": "deploy",
                  "secret_blob": "encrypted"
                }
              ],
              "known_hosts": { "192.0.2.10:22": "SHA256:legacy" }
            }"#,
        )
        .unwrap();

        let db = dir.path().join("nexshell.db");
        let storage = Storage::open(&db, Some(&legacy)).unwrap();
        let (profile, blob) = storage.get_stored("legacy-1").unwrap();
        assert_eq!(profile.name, "legacy host");
        assert_eq!(blob.as_deref(), Some("encrypted"));
        assert_eq!(
            storage.known_host("192.0.2.10", 22).as_deref(),
            Some("SHA256:legacy")
        );
        assert!(!legacy.exists());
        assert!(dir.path().join("nexshell.json.migrated").exists());
    }

    #[test]
    fn persists_security_audits() {
        let dir = tempfile::tempdir().unwrap();
        let storage = test_storage(&dir);
        let report = crate::models::SecurityReport {
            id: None,
            timestamp: 123,
            profile_id: "p1".into(),
            profile_name: "prod".into(),
            hostname: "web-01".into(),
            score: 72,
            summary: crate::models::SecuritySummary {
                critical: 0,
                high: 1,
                medium: 1,
                low: 0,
                info: 0,
                passed: 8,
            },
            findings: vec![crate::models::SecurityFinding {
                id: "test".into(),
                title: "test finding".into(),
                severity: "high".into(),
                category: "SSH".into(),
                status: "fail".into(),
                detail: "detail".into(),
                evidence: "evidence".into(),
                remediation: "fix".into(),
                fixable: false,
            }],
            cron: None,
            duration_ms: 10,
        };
        let id = storage.insert_security_audit(&report).unwrap();
        let audits = storage.list_security_audits(Some("p1"), 10).unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].score, 72);
        let restored = storage.get_security_audit(id).unwrap().unwrap();
        assert_eq!(restored.id, Some(id));
        assert_eq!(restored.findings.len(), 1);
        assert_eq!(restored.findings[0].severity, "high");
    }

    #[test]
    fn stores_filters_and_clears_execution_logs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = test_storage(&dir);
        let base = NewExecutionLog {
            timestamp: 100,
            profile_id: Some("p1".into()),
            profile_name: Some("prod".into()),
            category: "service".into(),
            action: "exec".into(),
            target: None,
            command: Some("systemctl status nginx".into()),
            status: "success".into(),
            exit_code: Some(0),
            duration_ms: Some(12),
            output: Some("active".into()),
            error: None,
            metadata_json: None,
        };
        storage.insert_log(&base).unwrap();
        storage
            .insert_log(&NewExecutionLog {
                timestamp: 101,
                category: "filesystem".into(),
                command: Some("rm -f /tmp/a".into()),
                status: "error".into(),
                error: Some("permission denied".into()),
                profile_id: Some("p2".into()),
                ..base.clone()
            })
            .unwrap();

        let all = storage
            .list_logs(&LogFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.len(), 2);

        let filtered = storage
            .list_logs(&LogFilter {
                category: Some("service".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].action, "exec");

        let searched = storage
            .list_logs(&LogFilter {
                search: Some("nginx".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(searched.len(), 1);

        assert_eq!(storage.clear_logs(Some("p2")).unwrap(), 1);
        assert_eq!(storage.clear_logs(None).unwrap(), 1);
        assert!(storage.list_logs(&LogFilter::default()).unwrap().is_empty());
    }

    #[test]
    fn verifies_forensic_chain_of_custody_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let storage = test_storage(&dir);

        let log1 = NewExecutionLog {
            timestamp: 1000,
            profile_id: Some("p1".into()),
            profile_name: Some("bastion".into()),
            category: "audit".into(),
            action: "exec".into(),
            target: Some("/etc/shadow".into()),
            command: Some("stat /etc/shadow".into()),
            status: "success".into(),
            exit_code: Some(0),
            duration_ms: Some(15),
            output: Some("000 root root".into()),
            error: None,
            metadata_json: None,
        };
        let log2 = NewExecutionLog {
            timestamp: 1005,
            profile_id: Some("p1".into()),
            profile_name: Some("bastion".into()),
            category: "service".into(),
            action: "restart".into(),
            target: Some("sshd".into()),
            command: Some("systemctl restart sshd".into()),
            status: "success".into(),
            exit_code: Some(0),
            duration_ms: Some(210),
            output: Some("active".into()),
            error: None,
            metadata_json: None,
        };

        let id1 = storage.insert_log(&log1).unwrap();
        let id2 = storage.insert_log(&log2).unwrap();

        let logs = storage.list_logs(&LogFilter::default()).unwrap();
        assert_eq!(logs.len(), 2);
        let row2 = logs.iter().find(|l| l.id == id2).unwrap();
        let row1 = logs.iter().find(|l| l.id == id1).unwrap();

        assert_eq!(row1.prev_hash, GENESIS_HASH);
        assert!(!row1.record_hash.is_empty());
        assert!(!row1.signature.is_empty());

        assert_eq!(row2.prev_hash, row1.record_hash);
        assert!(!row2.record_hash.is_empty());
        assert!(!row2.signature.is_empty());

        // Chain is valid
        let report = storage.verify_log_chain().unwrap();
        assert!(report.valid);
        assert_eq!(report.total_records, 2);
        assert_eq!(report.verified_records, 2);
        assert_eq!(report.broken_at_id, None);
        assert_eq!(report.first_hash, row1.record_hash);
        assert_eq!(report.latest_hash, row2.record_hash);

        // Tamper test: modify payload directly via raw SQL
        {
            let conn = storage.lock().unwrap();
            conn.execute(
                "UPDATE execution_logs SET command = 'stat /etc/passwd' WHERE id = ?1",
                params![id1],
            )
            .unwrap();
        }

        // Verification must catch the tampering immediately
        let tampered_report = storage.verify_log_chain().unwrap();
        assert!(!tampered_report.valid);
        assert_eq!(tampered_report.broken_at_id, Some(id1));
        assert!(tampered_report
            .failure_reason
            .as_ref()
            .unwrap()
            .contains("Payload integrity violation"));
    }
}

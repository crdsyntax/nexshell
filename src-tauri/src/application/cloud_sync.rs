use crate::error::{AppError, AppResult};
use crate::infrastructure::cloud::{
    self, CloudClient, CloudConfig, CloudMode, CloudStore, DownloadOutcome, RemoteDatabase,
    UploadOutcome, CLOUD_CA_FILE, DBHUB_CA_PEM, DEFAULT_DB_NAME,
};
use crate::infrastructure::crypto::SecretBox;
use crate::infrastructure::storage::Storage;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

const AUTO_PUSH_DEBOUNCE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudConfigView {
    pub mode: CloudMode,
    pub base_url: String,
    pub db_name: String,
    pub auto_sync: bool,
    pub ca_pem_path: String,
    pub last_version: i64,
    pub last_sha256: String,
    pub last_synced_at: String,
    pub has_token: bool,
}

impl From<&CloudConfig> for CloudConfigView {
    fn from(config: &CloudConfig) -> Self {
        Self {
            mode: config.mode,
            base_url: config.base_url.clone(),
            db_name: config.db_name.clone(),
            auto_sync: config.auto_sync,
            ca_pem_path: config.ca_pem_path.clone(),
            last_version: config.last_version,
            last_sha256: config.last_sha256.clone(),
            last_synced_at: config.last_synced_at.clone(),
            has_token: config.has_token(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudConfigInput {
    pub mode: CloudMode,
    pub base_url: String,
    #[serde(default)]
    pub db_name: String,
    #[serde(default)]
    pub auto_sync: bool,
    #[serde(default)]
    pub ca_pem_path: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudTestResult {
    pub base_url: String,
    pub service: String,
    pub server_version: i64,
    pub database_count: usize,
    pub remote: Option<RemoteDatabase>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudStatus {
    pub mode: CloudMode,
    pub base_url: String,
    pub db_name: String,
    pub auto_sync: bool,
    pub has_token: bool,
    pub last_version: i64,
    pub last_sha256: String,
    pub last_synced_at: String,
    pub local_sha256: String,
    pub local_bytes: u64,
    pub local_changes: bool,
    pub remote: Option<RemoteDatabase>,
    pub reachable: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CloudPushOutcome {
    Pushed {
        version: i64,
        sha256: String,
        synced_at: String,
    },
    Unchanged {
        version: i64,
        sha256: String,
    },
    Conflict {
        remote_version: i64,
        remote_sha256: String,
        remote_updated_at: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CloudPullOutcome {
    Pulled {
        version: i64,
        sha256: String,
        backup_path: Option<String>,
    },
    UpToDate {
        version: i64,
        sha256: String,
    },
}

#[derive(Debug, Clone)]
pub struct CloudBootstrap {
    pub imported_token: bool,
    pub pulled: bool,
}

pub struct CloudSyncService {
    data_dir: PathBuf,
    db_path: PathBuf,
    store: CloudStore,
    storage: Arc<Storage>,
    secrets: Arc<SecretBox>,
    config_lock: std::sync::Mutex<()>,
}

impl CloudSyncService {
    pub fn new(data_dir: &Path, storage: Arc<Storage>, secrets: Arc<SecretBox>) -> Arc<Self> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let service = Arc::new(Self {
            data_dir: data_dir.to_path_buf(),
            db_path: storage.path().to_path_buf(),
            store: CloudStore::new(data_dir),
            storage: storage.clone(),
            secrets,
            config_lock: std::sync::Mutex::new(()),
        });

        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = tx.send(());
        });
        storage.set_write_hook(hook);
        service.clone().spawn_auto_push(rx);
        service
    }

    fn spawn_auto_push(self: Arc<Self>, mut rx: UnboundedReceiver<()>) {
        tauri::async_runtime::spawn(async move {
            loop {
                if rx.recv().await.is_none() {
                    break;
                }
                loop {
                    match tokio::time::timeout(AUTO_PUSH_DEBOUNCE, rx.recv()).await {
                        Ok(Some(())) => continue,
                        Ok(None) => return,
                        Err(_) => break,
                    }
                }
                if let Err(error) = self.push(false).await {
                    tracing::debug!(
                        target: "twoshell::cloud",
                        "automatic push skipped: {}",
                        error
                    );
                }
            }
        });
    }

    pub fn config_view(&self) -> AppResult<CloudConfigView> {
        let config = self.store.load()?;
        Ok(CloudConfigView::from(&config))
    }

    pub fn set_config(&self, input: CloudConfigInput) -> AppResult<CloudConfigView> {
        let _guard = self
            .config_lock
            .lock()
            .map_err(|_| AppError::Storage("cloud configuration lock poisoned".into()))?;

        let base_url = cloud::validate_base_url(&input.base_url)?;
        let db_name = if input.db_name.trim().is_empty() {
            DEFAULT_DB_NAME.to_string()
        } else {
            cloud::validate_db_name(&input.db_name)?
        };
        let ca_pem_path = self.resolve_ca_path(&input.ca_pem_path)?;
        let mut config = self.store.load()?;

        config.mode = input.mode;
        config.base_url = base_url;
        config.db_name = db_name;
        config.auto_sync = input.auto_sync;
        config.ca_pem_path = ca_pem_path;

        if input.clear_token {
            config.token_enc = None;
        }
        if let Some(token) = input.token.as_deref().map(str::trim) {
            if !token.is_empty() {
                if token.len() > 4_096 || token.chars().any(char::is_control) {
                    return Err(AppError::Validation(
                        "the cloud token contains invalid characters".into(),
                    ));
                }
                config.token_enc = Some(self.secrets.encrypt(token)?);
            }
        }

        self.store.save(&config)?;
        Ok(CloudConfigView::from(&config))
    }

    fn resolve_ca_path(&self, raw: &str) -> AppResult<String> {
        let value = raw.trim();
        let path = if value.is_empty() {
            self.data_dir.join(CLOUD_CA_FILE)
        } else {
            PathBuf::from(value)
        };
        if !path.exists() && path == self.data_dir.join(CLOUD_CA_FILE) {
            std::fs::write(&path, DBHUB_CA_PEM)?;
        }
        if !path.exists() {
            return Err(AppError::Validation(format!(
                "cloud CA certificate not found at {}",
                path.display()
            )));
        }
        cloud::validate_ca_file(&path)?;
        Ok(path.to_string_lossy().to_string())
    }

    fn decrypt_token(&self, config: &CloudConfig) -> AppResult<String> {
        let blob = config
            .token_enc
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                AppError::Auth(
                    "no cloud token is stored; paste the app token and save the configuration"
                        .into(),
                )
            })?;
        self.secrets.decrypt(blob).map_err(|_| {
            AppError::Crypto(
                "the stored cloud token cannot be decrypted with this master key".into(),
            )
        })
    }

    fn client(&self, config: &CloudConfig) -> AppResult<CloudClient> {
        let token = self.decrypt_token(config)?;
        CloudClient::build(
            &config.base_url,
            &config.db_name,
            &config.ca_pem_path,
            &token,
        )
    }

    fn require_cloud(config: &CloudConfig) -> AppResult<()> {
        if config.mode != CloudMode::Cloud {
            return Err(AppError::Cloud(
                "cloud mode is disabled; select Cloud and save the configuration first".into(),
            ));
        }
        Ok(())
    }

    pub async fn test(
        &self,
        base_url: Option<String>,
        token: Option<String>,
    ) -> AppResult<CloudTestResult> {
        let config = self.store.load()?;
        let base_url = match base_url.filter(|value| !value.trim().is_empty()) {
            Some(value) => cloud::validate_base_url(&value)?,
            None => cloud::validate_base_url(&config.base_url)?,
        };
        let token = match token.filter(|value| !value.trim().is_empty()) {
            Some(value) => value,
            None => self.decrypt_token(&config)?,
        };
        let client = CloudClient::build(&base_url, &config.db_name, &config.ca_pem_path, &token)?;
        let health = client.health().await?;
        if health.status != "ok" {
            return Err(AppError::Cloud(format!(
                "the cloud server reported status {:?}",
                health.status
            )));
        }
        let databases = client.databases().await?;
        let remote = databases
            .iter()
            .find(|entry| entry.name == config.db_name)
            .cloned();
        Ok(CloudTestResult {
            base_url,
            service: health.service,
            server_version: health.version,
            database_count: databases.len(),
            remote,
        })
    }

    pub async fn status(&self) -> AppResult<CloudStatus> {
        let config = self.store.load()?;
        let (local_sha256, local_bytes) = self.local_snapshot()?;
        let local_changes = self.local_changes(&config, &local_sha256)?;
        let mut status = CloudStatus {
            mode: config.mode,
            base_url: config.base_url.clone(),
            db_name: config.db_name.clone(),
            auto_sync: config.auto_sync,
            has_token: config.has_token(),
            last_version: config.last_version,
            last_sha256: config.last_sha256.clone(),
            last_synced_at: config.last_synced_at.clone(),
            local_sha256,
            local_bytes,
            local_changes,
            remote: None,
            reachable: false,
            error: None,
        };

        if config.mode != CloudMode::Cloud {
            return Ok(status);
        }

        match self.client(&config) {
            Ok(client) => match client.remote_entry().await {
                Ok(entry) => {
                    status.reachable = true;
                    status.remote = entry;
                }
                Err(error) => status.error = Some(error.to_string()),
            },
            Err(error) => status.error = Some(error.to_string()),
        }
        Ok(status)
    }

    pub async fn push(&self, force: bool) -> AppResult<CloudPushOutcome> {
        let config = self.store.load()?;
        Self::require_cloud(&config)?;
        let client = self.client(&config)?;

        let (snapshot_dir, snapshot_path, _bytes) = self.snapshot_file()?;
        let payload = std::fs::read(&snapshot_path)?;
        drop(snapshot_dir);
        let sha256 = cloud::sha256_hex(&payload);

        let base_version = if force {
            client
                .remote_entry()
                .await?
                .map(|entry| entry.version)
                .unwrap_or(0)
        } else {
            config.last_version
        };

        if !force && !config.last_sha256.is_empty() && sha256 == config.last_sha256 {
            let remote = client.remote_entry().await?;
            let remote_version = remote.as_ref().map(|entry| entry.version).unwrap_or(0);
            if remote_version == config.last_version {
                return Ok(CloudPushOutcome::Unchanged {
                    version: config.last_version,
                    sha256,
                });
            }
            return Ok(CloudPushOutcome::Conflict {
                remote_version,
                remote_sha256: remote
                    .as_ref()
                    .map(|entry| entry.sha256.clone())
                    .unwrap_or_default(),
                remote_updated_at: remote
                    .as_ref()
                    .map(|entry| entry.updated_at.clone())
                    .unwrap_or_default(),
            });
        }

        match client.upload(payload, base_version).await? {
            UploadOutcome::Uploaded(entry) => {
                self.record_sync(entry.version, &entry.sha256, &entry.updated_at)?;
                Ok(CloudPushOutcome::Pushed {
                    version: entry.version,
                    sha256: entry.sha256,
                    synced_at: entry.updated_at,
                })
            }
            UploadOutcome::Conflict(current) => Ok(CloudPushOutcome::Conflict {
                remote_version: current.version,
                remote_sha256: current.sha256,
                remote_updated_at: current.updated_at,
            }),
        }
    }

    pub async fn pull(&self) -> AppResult<CloudPullOutcome> {
        let config = self.store.load()?;
        Self::require_cloud(&config)?;
        let client = self.client(&config)?;
        let (local_sha256, _local_bytes) = self.local_snapshot()?;

        let snapshot = match client.download(Some(&config.last_sha256)).await? {
            DownloadOutcome::NotModified => {
                return Ok(CloudPullOutcome::UpToDate {
                    version: config.last_version,
                    sha256: config.last_sha256.clone(),
                });
            }
            DownloadOutcome::Snapshot(snapshot) => snapshot,
        };

        if snapshot.sha256 == local_sha256 {
            self.record_sync(snapshot.version, &snapshot.sha256, &snapshot.updated_at)?;
            return Ok(CloudPullOutcome::UpToDate {
                version: snapshot.version,
                sha256: snapshot.sha256,
            });
        }

        if self.local_changes(&config, &local_sha256)? {
            return Err(AppError::Cloud(
                "the local database has changes that were never uploaded; upload them first so a \
                 download does not discard local work"
                    .into(),
            ));
        }

        let parent = self.db_parent()?;
        let staging = tempfile::Builder::new()
            .prefix(".cloud-pull-")
            .tempdir_in(&parent)?;
        let staged = staging.path().join("snapshot.db");
        std::fs::write(&staged, &snapshot.bytes)?;
        cloud::validate_snapshot_file(&staged)?;

        let backup = self.storage.replace_database(&staged)?;
        self.record_sync(snapshot.version, &snapshot.sha256, &snapshot.updated_at)?;
        Ok(CloudPullOutcome::Pulled {
            version: snapshot.version,
            sha256: snapshot.sha256,
            backup_path: backup.map(|path| path.to_string_lossy().to_string()),
        })
    }

    fn local_changes(&self, config: &CloudConfig, local_sha256: &str) -> AppResult<bool> {
        let has_user_data = self.storage.has_user_data()?;
        Ok(should_block_pull(
            &config.last_sha256,
            config.last_version,
            local_sha256,
            has_user_data,
        ))
    }

    fn local_snapshot(&self) -> AppResult<(String, u64)> {
        let (_dir, path, bytes) = self.snapshot_file()?;
        let sha256 = cloud::sha256_file(&path)?;
        Ok((sha256, bytes))
    }

    fn snapshot_file(&self) -> AppResult<(tempfile::TempDir, PathBuf, u64)> {
        let parent = self.db_parent()?;
        let dir = tempfile::Builder::new()
            .prefix(".cloud-snapshot-")
            .tempdir_in(parent)?;
        let path = dir.path().join("snapshot.db");
        self.storage.snapshot_to(&path)?;
        let bytes = std::fs::metadata(&path)?.len();
        Ok((dir, path, bytes))
    }

    fn db_parent(&self) -> AppResult<PathBuf> {
        self.db_path
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| AppError::Storage("database path has no parent directory".into()))
    }

    fn record_sync(&self, version: i64, sha256: &str, updated_at: &str) -> AppResult<()> {
        let _guard = self
            .config_lock
            .lock()
            .map_err(|_| AppError::Storage("cloud configuration lock poisoned".into()))?;
        let mut config = self.store.load()?;
        config.last_version = version;
        config.last_sha256 = sha256.to_string();
        config.last_synced_at = if updated_at.is_empty() {
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
        } else {
            updated_at.to_string()
        };
        self.store.save(&config)
    }
}

/// Local work blocks a destructive pull until it has been uploaded.
pub fn should_block_pull(
    last_sha256: &str,
    last_version: i64,
    local_sha256: &str,
    has_user_data: bool,
) -> bool {
    if !last_sha256.is_empty() {
        return last_sha256 != local_sha256;
    }
    if last_version > 0 {
        return true;
    }
    has_user_data
}

/// Startup hook, called before `Storage::open`. Provisions the token, seeds the
/// CA and optionally pulls a snapshot. Network problems never abort the boot.
pub fn bootstrap(
    data_dir: &Path,
    db_path: &Path,
    secrets: &SecretBox,
) -> AppResult<CloudBootstrap> {
    let store = CloudStore::new(data_dir);
    store.ensure_defaults()?;
    let imported_token = store.provision_token(secrets)?;
    let config = store.load()?;

    if config.mode != CloudMode::Cloud || !config.auto_sync {
        return Ok(CloudBootstrap {
            imported_token,
            pulled: false,
        });
    }

    let token = match config
        .token_enc
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        Some(blob) => match secrets.decrypt(blob) {
            Ok(token) => token,
            Err(error) => {
                tracing::warn!(
                    target: "twoshell::cloud",
                    "startup pull skipped: stored token cannot be decrypted ({})",
                    error
                );
                return Ok(CloudBootstrap {
                    imported_token,
                    pulled: false,
                });
            }
        },
        None => {
            tracing::warn!(
                target: "twoshell::cloud",
                "startup pull skipped: cloud mode has no token"
            );
            return Ok(CloudBootstrap {
                imported_token,
                pulled: false,
            });
        }
    };

    let outcome = tauri::async_runtime::block_on(async {
        let client = CloudClient::build(
            &config.base_url,
            &config.db_name,
            &config.ca_pem_path,
            &token,
        )?;
        let snapshot = match client.download(Some(&config.last_sha256)).await? {
            DownloadOutcome::NotModified => None,
            DownloadOutcome::Snapshot(snapshot) => Some(snapshot),
        };
        Ok::<_, AppError>(snapshot)
    });

    let snapshot = match outcome {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => {
            return Ok(CloudBootstrap {
                imported_token,
                pulled: false,
            })
        }
        Err(error) => {
            tracing::warn!(
                target: "twoshell::cloud",
                "startup pull failed, continuing with the local database: {}",
                error
            );
            return Ok(CloudBootstrap {
                imported_token,
                pulled: false,
            });
        }
    };

    let installed = install_startup_snapshot(db_path, &snapshot.bytes).and_then(|()| {
        record_startup_sync(
            &store,
            snapshot.version,
            &snapshot.sha256,
            &snapshot.updated_at,
        )
    });
    match installed {
        Ok(()) => Ok(CloudBootstrap {
            imported_token,
            pulled: true,
        }),
        Err(error) => {
            tracing::error!(
                target: "twoshell::cloud",
                "startup snapshot could not be installed, continuing with the local database: {}",
                error
            );
            Ok(CloudBootstrap {
                imported_token,
                pulled: false,
            })
        }
    }
}

fn record_startup_sync(
    store: &CloudStore,
    version: i64,
    sha256: &str,
    updated_at: &str,
) -> AppResult<()> {
    let mut config = store.load()?;
    config.last_version = version;
    config.last_sha256 = sha256.to_string();
    config.last_synced_at = if updated_at.is_empty() {
        Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        updated_at.to_string()
    };
    store.save(&config)
}

fn install_startup_snapshot(db_path: &Path, bytes: &[u8]) -> AppResult<()> {
    let parent = db_path
        .parent()
        .ok_or_else(|| AppError::Storage("database path has no parent directory".into()))?;
    std::fs::create_dir_all(parent)?;
    crate::infrastructure::storage::checkpoint_database_file(db_path)?;
    let staging = tempfile::Builder::new()
        .prefix(".cloud-boot-")
        .tempdir_in(parent)?;
    let staged = staging.path().join("snapshot.db");
    std::fs::write(&staged, bytes)?;
    cloud::validate_snapshot_file(&staged)?;

    if db_path.exists() {
        let epoch = Utc::now().timestamp();
        let name = db_path
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_else(|| DEFAULT_DB_NAME.to_string());
        let backup = db_path.with_file_name(format!("{name}.pre-pull-{epoch}"));
        std::fs::copy(db_path, &backup).map_err(|error| {
            AppError::Storage(format!(
                "cannot back up the local database to {}: {error}",
                backup.display()
            ))
        })?;
    }

    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
        let _ = std::fs::remove_file(sidecar);
    }
    std::fs::copy(&staged, db_path).map_err(|error| {
        AppError::Storage(format!(
            "cannot install the startup snapshot at {}: {error}",
            db_path.display()
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_changes_block_destructive_pulls() {
        assert!(should_block_pull("", 0, "abc", true));
        assert!(!should_block_pull("", 0, "abc", false));
        assert!(should_block_pull("abc", 3, "def", false));
        assert!(!should_block_pull("abc", 3, "abc", true));
        assert!(should_block_pull("", 2, "abc", false));
    }

    #[test]
    fn startup_snapshot_installation_backs_up_and_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nexshell.db");
        let staging = tempfile::tempdir_in(dir.path()).unwrap();
        let snapshot = staging.path().join("snapshot.db");
        {
            let storage = Storage::open(&db_path, None).unwrap();
            storage
                .upsert(
                    crate::models::ConnectionProfile {
                        id: "abc".into(),
                        name: "prod".into(),
                        host: "10.0.0.1".into(),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap();
            storage.snapshot_to(&snapshot).unwrap();
            storage.delete("abc").unwrap();
        }
        let bytes = std::fs::read(&snapshot).unwrap();
        install_startup_snapshot(&db_path, &bytes).unwrap();
        let restored = Storage::open(&db_path, None).unwrap();
        assert_eq!(restored.list_stored().len(), 1);
        let backups = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains("pre-pull-"))
            .count();
        assert_eq!(backups, 1);
    }

    #[test]
    fn config_view_never_exposes_the_token() {
        let config = CloudConfig {
            mode: CloudMode::Cloud,
            token_enc: Some("ciphertext".into()),
            last_version: 4,
            ..CloudConfig::default()
        };
        let view = CloudConfigView::from(&config);
        assert!(view.has_token);
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("ciphertext"));
        assert!(!json.contains("tokenEnc"));
        assert!(json.contains("\"hasToken\":true"));
        assert!(json.contains("\"lastVersion\":4"));
    }

    #[test]
    fn push_outcome_serializes_as_tagged_union() {
        let outcome = CloudPushOutcome::Conflict {
            remote_version: 7,
            remote_sha256: "deadbeef".into(),
            remote_updated_at: "2026-01-01T00:00:00Z".into(),
        };
        let json = serde_json::to_value(&outcome).unwrap();
        assert_eq!(json["kind"], "conflict");
        assert_eq!(json["remoteVersion"], 7);
    }

    #[test]
    fn pull_outcome_serializes_as_tagged_union() {
        let outcome = CloudPullOutcome::Pulled {
            version: 2,
            sha256: "aa".into(),
            backup_path: Some("/tmp/x".into()),
        };
        let json = serde_json::to_value(&outcome).unwrap();
        assert_eq!(json["kind"], "pulled");
        assert_eq!(json["backupPath"], "/tmp/x");
    }
}

use crate::error::{AppError, AppResult};
use crate::infrastructure::crypto::SecretBox;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CLOUD_CONFIG_FILE: &str = "cloud.json";
pub const CLOUD_TOKEN_FILE: &str = "cloud.token";
pub const CLOUD_CA_FILE: &str = "dbhub-ca.pem";
pub const DEFAULT_BASE_URL: &str = "https://201.32.132.155:8443";
pub const DEFAULT_DB_NAME: &str = "nexshell.db";

/// Public CA used to pin the dbhub TLS certificate. Public material only.
pub const DBHUB_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBizCCATGgAwIBAgIUJtmG2WN/Q+9O6xkbjq0X2jqekagwCgYIKoZIzj0EAwIw
EzERMA8GA1UEAwwIZGJodWItY2EwHhcNMjYxMTI4MTczNzA0WhcNMzYxMTI1MTcz
NzA0WjATMREwDwYDVQQDDAhkYmh1Yi1jYTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABBSAqVW/zNvowKueVULPaJl+iPEeStx7iEVUR982xQOAZ2YRts1aoxQv4ufC
hfaEpu+BeloamBb3Bl/7InMrDF2jYzBhMB0GA1UdDgQWBBTlFLZ/+/QM3hsVmktT
8R+3IfZxxDAfBgNVHSMEGDAWgBTlFLZ/+/QM3hsVmktT8R+3IfZxxDAPBgNVHRMB
Af8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiB1pizA
xbx3WZglA2hcpfYy/4wB85GNIwN0OwyafBgVrQIhAJ7lSQWxyTUUdy/CMQhoos0k
d8kOQ6Su1fwbxmz/ZAhq
-----END CERTIFICATE-----
";

const MAX_BASE_URL_LEN: usize = 2_048;
const MAX_DB_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CloudMode {
    #[default]
    Local,
    Cloud,
}

/// On-disk configuration (`app_data_dir/cloud.json`). Never leaves the
/// infrastructure layer with `token_enc` populated: the IPC view omits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudConfig {
    pub mode: CloudMode,
    pub base_url: String,
    pub db_name: String,
    pub auto_sync: bool,
    pub ca_pem_path: String,
    pub last_version: i64,
    pub last_sha256: String,
    pub last_synced_at: String,
    pub token_enc: Option<String>,
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            mode: CloudMode::Local,
            base_url: DEFAULT_BASE_URL.to_string(),
            db_name: DEFAULT_DB_NAME.to_string(),
            auto_sync: false,
            ca_pem_path: String::new(),
            last_version: 0,
            last_sha256: String::new(),
            last_synced_at: String::new(),
            token_enc: None,
        }
    }
}

impl CloudConfig {
    pub fn has_token(&self) -> bool {
        self.token_enc
            .as_deref()
            .is_some_and(|value| !value.is_empty())
    }
}

pub fn validate_base_url(raw: &str) -> AppResult<String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(AppError::Validation(
            "cloud server URL is required (expected an https:// origin)".into(),
        ));
    }
    if value.len() > MAX_BASE_URL_LEN {
        return Err(AppError::Validation(format!(
            "cloud server URL is too long (max {MAX_BASE_URL_LEN} characters)"
        )));
    }
    if !value.starts_with("https://") {
        return Err(AppError::Validation(
            "cloud server URL must start with https:// (TLS is mandatory)".into(),
        ));
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '"')
    {
        return Err(AppError::Validation(
            "cloud server URL contains invalid characters".into(),
        ));
    }
    let authority = value.trim_start_matches("https://");
    if authority.is_empty() || authority.starts_with('/') {
        return Err(AppError::Validation(
            "cloud server URL is missing a host".into(),
        ));
    }
    if authority.contains('@') {
        return Err(AppError::Validation(
            "cloud server URL must not embed credentials".into(),
        ));
    }
    Ok(value.trim_end_matches('/').to_string())
}

pub fn validate_db_name(raw: &str) -> AppResult<String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_DB_NAME_LEN {
        return Err(AppError::Validation(format!(
            "database name must have 1..{MAX_DB_NAME_LEN} characters"
        )));
    }
    let mut chars = value.chars();
    let first_ok = chars
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit());
    let rest_ok = value
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-'));
    if !first_ok || !rest_ok || value.contains("..") {
        return Err(AppError::Validation(
            "database name may only contain a-z, 0-9, '.', '_' and '-'".into(),
        ));
    }
    Ok(value.to_string())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sha256_file(path: &Path) -> AppResult<String> {
    let bytes = std::fs::read(path)?;
    Ok(sha256_hex(&bytes))
}

pub fn validate_ca_file(path: &Path) -> AppResult<()> {
    let pem = std::fs::read(path).map_err(|error| {
        AppError::Validation(format!(
            "cannot read the cloud CA certificate at {}: {error}",
            path.display()
        ))
    })?;
    reqwest::Certificate::from_pem(&pem).map_err(|error| {
        AppError::Validation(format!(
            "the cloud CA certificate at {} is not a valid PEM: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Validates a snapshot before it can replace the live database: SQLite magic
/// bytes plus `PRAGMA quick_check`, mirroring the server-side check.
pub fn validate_snapshot_file(path: &Path) -> AppResult<()> {
    use std::io::Read;

    let mut file = std::fs::File::open(path).map_err(|error| {
        AppError::Cloud(format!("cannot read the downloaded snapshot: {error}"))
    })?;
    let mut magic = [0u8; 16];
    file.read_exact(&mut magic)
        .map_err(|_| AppError::Cloud("the downloaded snapshot is truncated".into()))?;
    if &magic != b"SQLite format 3\0" {
        return Err(AppError::Cloud(
            "the downloaded file is not a SQLite database".into(),
        ));
    }
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| {
                AppError::Cloud(format!("cannot open the downloaded snapshot: {error}"))
            })?;
    let result: String = conn
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|error| AppError::Cloud(format!("snapshot integrity check failed: {error}")))?;
    if result != "ok" {
        return Err(AppError::Cloud(format!(
            "the downloaded snapshot failed quick_check: {result}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CloudStore {
    dir: PathBuf,
}

impl CloudStore {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.join(CLOUD_CONFIG_FILE)
    }

    pub fn token_path(&self) -> PathBuf {
        self.dir.join(CLOUD_TOKEN_FILE)
    }

    fn backup_path(&self) -> PathBuf {
        self.dir.join(format!("{CLOUD_CONFIG_FILE}.bak"))
    }

    /// Loads the configuration, falling back to the last good backup. Missing
    /// configuration yields defaults without touching the network.
    pub fn load(&self) -> AppResult<CloudConfig> {
        let path = self.config_path();
        if !path.exists() {
            let backup = self.backup_path();
            if backup.exists() {
                return Self::read_config(&backup);
            }
            return Ok(CloudConfig::default());
        }
        match Self::read_config(&path) {
            Ok(config) => Ok(config),
            Err(error) => {
                let backup = self.backup_path();
                if backup.exists() {
                    tracing::warn!(
                        target: "twoshell::cloud",
                        "cloud.json is unreadable ({}); restoring {}",
                        error,
                        backup.display()
                    );
                    let recovered = Self::read_config(&backup)?;
                    self.save(&recovered)?;
                    Ok(recovered)
                } else {
                    Err(error)
                }
            }
        }
    }

    fn read_config(path: &Path) -> AppResult<CloudConfig> {
        let raw = std::fs::read_to_string(path).map_err(|error| {
            AppError::Storage(format!(
                "cannot read cloud configuration at {}: {error}",
                path.display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|error| {
            AppError::Validation(format!(
                "cloud configuration at {} is invalid: {error}",
                path.display()
            ))
        })
    }

    /// Atomic write: `cloud.json.tmp` + fsync + rename, keeping a `.bak` copy.
    pub fn save(&self, config: &CloudConfig) -> AppResult<()> {
        std::fs::create_dir_all(&self.dir)?;
        let path = self.config_path();
        let tmp = self.dir.join(format!("{CLOUD_CONFIG_FILE}.tmp"));
        let payload = serde_json::to_vec_pretty(config)?;
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&payload)?;
            file.sync_all()?;
        }
        restrict_permissions(&tmp)?;
        if path.exists() {
            std::fs::copy(&path, self.backup_path())?;
            restrict_permissions(&self.backup_path())?;
        }
        std::fs::rename(&tmp, &path).map_err(|error| {
            AppError::Storage(format!(
                "cannot persist cloud configuration at {}: {error}",
                path.display()
            ))
        })?;
        Ok(())
    }

    /// Loads the config, seeds the CA path and persists defaults on first run.
    pub fn ensure_defaults(&self) -> AppResult<CloudConfig> {
        std::fs::create_dir_all(&self.dir)?;
        let mut config = self.load()?;
        let ca_path = self.dir.join(CLOUD_CA_FILE);
        if config.ca_pem_path.trim().is_empty() {
            config.ca_pem_path = ca_path.to_string_lossy().to_string();
        }
        if !ca_path.exists() {
            std::fs::write(&ca_path, DBHUB_CA_PEM)?;
        }
        if !self.config_path().exists() {
            self.save(&config)?;
        }
        Ok(config)
    }

    /// Single-use provisioning: `cloud.token` (0600) is encrypted, stored as
    /// `token_enc` and deleted. Returns true when a token was imported.
    pub fn provision_token(&self, secrets: &SecretBox) -> AppResult<bool> {
        let path = self.token_path();
        if !path.exists() {
            return Ok(false);
        }
        check_token_permissions(&path);
        let raw = std::fs::read_to_string(&path).map_err(|error| {
            AppError::Storage(format!(
                "cannot read provisioning token at {}: {error}",
                path.display()
            ))
        })?;
        let token = raw.trim();
        if token.is_empty() {
            std::fs::remove_file(&path)?;
            return Ok(false);
        }
        let mut config = self.load()?;
        config.token_enc = Some(secrets.encrypt(token)?);
        if config.ca_pem_path.trim().is_empty() {
            config.ca_pem_path = self.dir.join(CLOUD_CA_FILE).to_string_lossy().to_string();
        }
        self.save(&config)?;
        std::fs::remove_file(&path)?;
        tracing::info!(target: "twoshell::cloud", "provisioning token imported into cloud.json");
        Ok(true)
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, mode).map_err(|error| {
        AppError::Storage(format!(
            "cannot restrict permissions on {}: {error}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> AppResult<()> {
    Ok(())
}

#[cfg(unix)]
fn check_token_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = std::fs::metadata(path) {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                target: "twoshell::cloud",
                "cloud.token has permissions {:o}; 0600 is recommended",
                mode
            );
        }
    }
}

#[cfg(not(unix))]
fn check_token_permissions(_path: &Path) {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDatabase {
    pub name: String,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudHealth {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub version: i64,
}

#[derive(Debug, Clone)]
pub struct RemoteSnapshot {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub version: i64,
    pub updated_at: String,
}

#[derive(Debug)]
pub enum DownloadOutcome {
    NotModified,
    Snapshot(RemoteSnapshot),
}

#[derive(Debug)]
pub enum UploadOutcome {
    Uploaded(RemoteDatabase),
    Conflict(RemoteDatabase),
}

/// Minimal HTTPS client pinned to the configured CA. Never builds a client
/// that accepts invalid certificates.
pub struct CloudClient {
    http: reqwest::Client,
    base_url: String,
    db_name: String,
    token: String,
}

impl CloudClient {
    pub fn build(base_url: &str, db_name: &str, ca_pem_path: &str, token: &str) -> AppResult<Self> {
        let base_url = validate_base_url(base_url)?;
        let db_name = validate_db_name(db_name)?;
        if token.trim().is_empty() {
            return Err(AppError::Auth(
                "cloud token is not configured; save an app token first".into(),
            ));
        }
        let ca_path = ca_pem_path.trim();
        if ca_path.is_empty() {
            return Err(AppError::Validation(
                "cloud CA certificate path is not configured".into(),
            ));
        }
        let pem = std::fs::read(ca_path).map_err(|error| {
            AppError::Validation(format!(
                "cannot read the cloud CA certificate at {ca_path}: {error}"
            ))
        })?;
        let certificate = reqwest::Certificate::from_pem(&pem).map_err(|error| {
            AppError::Validation(format!(
                "the cloud CA certificate at {ca_path} is not a valid PEM: {error}"
            ))
        })?;
        let http = reqwest::Client::builder()
            .add_root_certificate(certificate)
            .tls_built_in_root_certs(false)
            .https_only(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(180))
            .build()
            .map_err(|error| AppError::Cloud(format!("cannot build the HTTPS client: {error}")))?;
        Ok(Self {
            http,
            base_url,
            db_name,
            token: token.trim().to_string(),
        })
    }

    fn url(&self, suffix: &str) -> String {
        format!("{}/v1/{suffix}", self.base_url)
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> AppResult<reqwest::Response> {
        let request = request.bearer_auth(&self.token);
        let response = request
            .send()
            .await
            .map_err(|error| self.network_error(error))?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let (code, message) = read_error_body(response).await;
        Err(self.status_error(status, &code, &message))
    }

    fn network_error(&self, error: reqwest::Error) -> AppError {
        if error.is_timeout() {
            AppError::Timeout(format!(
                "cloud server at {} did not answer in time",
                self.base_url
            ))
        } else if error.is_connect() {
            AppError::Cloud(format!(
                "cannot reach the cloud server at {}: {error}",
                self.base_url
            ))
        } else if error.is_builder() {
            AppError::Cloud(format!("invalid cloud request: {error}"))
        } else {
            AppError::Cloud(format!("cloud request failed: {error}"))
        }
    }

    fn status_error(&self, status: reqwest::StatusCode, code: &str, message: &str) -> AppError {
        let detail = if message.is_empty() {
            code.to_string()
        } else {
            format!("{code}: {message}")
        };
        match status.as_u16() {
            401 => AppError::Auth(
                "the cloud server rejected the token (HTTP 401); check the app token".into(),
            ),
            403 => AppError::Auth(format!(
                "the cloud token has no scope for {} (HTTP 403)",
                self.db_name
            )),
            404 => AppError::NotFound(format!(
                "{} was not found on the cloud server",
                self.db_name
            )),
            _ => AppError::Cloud(format!(
                "cloud server returned HTTP {} ({detail})",
                status.as_u16()
            )),
        }
    }

    pub async fn health(&self) -> AppResult<CloudHealth> {
        let response = self.send(self.http.get(self.url("health"))).await?;
        response
            .json::<CloudHealth>()
            .await
            .map_err(|error| AppError::Cloud(format!("invalid health response: {error}")))
    }

    pub async fn databases(&self) -> AppResult<Vec<RemoteDatabase>> {
        #[derive(Deserialize)]
        struct Payload {
            #[serde(default)]
            databases: Vec<RemoteDatabase>,
        }
        let response = self.send(self.http.get(self.url("databases"))).await?;
        let payload = response
            .json::<Payload>()
            .await
            .map_err(|error| AppError::Cloud(format!("invalid database list: {error}")))?;
        Ok(payload.databases)
    }

    pub async fn remote_entry(&self) -> AppResult<Option<RemoteDatabase>> {
        Ok(self
            .databases()
            .await?
            .into_iter()
            .find(|entry| entry.name == self.db_name))
    }

    pub async fn download(&self, if_none_match: Option<&str>) -> AppResult<DownloadOutcome> {
        let mut request = self
            .http
            .get(self.url(&format!("databases/{}", self.db_name)));
        if let Some(sha) = if_none_match.filter(|value| !value.is_empty()) {
            request = request.header(reqwest::header::IF_NONE_MATCH, format!("\"{sha}\""));
        }
        let response = request
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|error| self.network_error(error))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(DownloadOutcome::NotModified);
        }
        let response = self.check_response(response).await?;
        let headers = response.headers().clone();
        let header_sha = header_string(&headers, "x-db-sha256");
        let version = header_string(&headers, "x-db-version")
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0);
        let updated_at = header_string(&headers, "x-db-updated-at").unwrap_or_default();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| self.network_error(error))?
            .to_vec();
        if bytes.is_empty() {
            return Err(AppError::Cloud(
                "the cloud server returned an empty snapshot".into(),
            ));
        }
        let sha256 = match header_sha.filter(|value| !value.is_empty()) {
            Some(value) if value.len() == 64 => value.to_ascii_lowercase(),
            _ => sha256_hex(&bytes),
        };
        let computed = sha256_hex(&bytes);
        if computed != sha256 {
            return Err(AppError::Cloud(
                "the downloaded snapshot does not match the server checksum".into(),
            ));
        }
        Ok(DownloadOutcome::Snapshot(RemoteSnapshot {
            bytes,
            sha256,
            version,
            updated_at,
        }))
    }

    pub async fn upload(&self, bytes: Vec<u8>, base_version: i64) -> AppResult<UploadOutcome> {
        let response = self
            .http
            .put(self.url(&format!("databases/{}", self.db_name)))
            .header("X-Db-Base-Version", base_version.to_string())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|error| self.network_error(error))?;

        if response.status() == reqwest::StatusCode::CONFLICT {
            #[derive(Deserialize)]
            struct Conflict {
                #[serde(default)]
                current: Option<RemoteDatabase>,
            }
            let payload = response
                .json::<Conflict>()
                .await
                .unwrap_or(Conflict { current: None });
            let current = payload.current.unwrap_or_else(|| RemoteDatabase {
                name: self.db_name.clone(),
                bytes: 0,
                sha256: String::new(),
                version: 0,
                updated_at: String::new(),
                updated_by: String::new(),
            });
            return Ok(UploadOutcome::Conflict(current));
        }

        let response = self.check_response(response).await?;
        response
            .json::<RemoteDatabase>()
            .await
            .map(UploadOutcome::Uploaded)
            .map_err(|error| AppError::Cloud(format!("invalid upload response: {error}")))
    }

    async fn check_response(&self, response: reqwest::Response) -> AppResult<reqwest::Response> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let (code, message) = read_error_body(response).await;
        Err(self.status_error(status, &code, &message))
    }
}

fn header_string(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
}

async fn read_error_body(response: reqwest::Response) -> (String, String) {
    #[derive(Deserialize)]
    struct Envelope {
        error: Detail,
    }
    #[derive(Deserialize)]
    struct Detail {
        #[serde(default)]
        code: String,
        #[serde(default)]
        message: String,
    }
    let status = response.status().as_u16();
    match response.json::<Envelope>().await {
        Ok(envelope) => (envelope.error.code, envelope.error.message),
        Err(_) => (format!("http_{status}"), String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_local_and_offline() {
        let config = CloudConfig::default();
        assert_eq!(config.mode, CloudMode::Local);
        assert!(!config.auto_sync);
        assert!(!config.has_token());
        assert_eq!(config.db_name, DEFAULT_DB_NAME);
    }

    #[test]
    fn rejects_non_https_and_injected_urls() {
        assert!(validate_base_url("http://example.com").is_err());
        assert!(validate_base_url("https://").is_err());
        assert!(validate_base_url("https://host\nX: 1").is_err());
        assert_eq!(
            validate_base_url("https://201.32.132.155:8443/").unwrap(),
            "https://201.32.132.155:8443"
        );
    }

    #[test]
    fn validates_database_names() {
        assert!(validate_db_name("nexshell.db").is_ok());
        assert!(validate_db_name("qa-studio-01.db").is_ok());
        assert!(validate_db_name("../etc/passwd").is_err());
        assert!(validate_db_name("").is_err());
        assert!(validate_db_name("NexShell.db").is_err());
        assert!(validate_db_name("a b.db").is_err());
    }

    #[test]
    fn config_roundtrip_keeps_encrypted_token_out_of_serialized_views() {
        let dir = tempfile::tempdir().unwrap();
        let store = CloudStore::new(dir.path());
        let mut config = store.ensure_defaults().unwrap();
        assert!(dir.path().join(CLOUD_CA_FILE).exists());
        config.mode = CloudMode::Cloud;
        config.auto_sync = true;
        config.token_enc = Some("blob".into());
        store.save(&config).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded, config);
        assert!(loaded.has_token());
    }

    #[test]
    fn provisioning_encrypts_and_deletes_the_plaintext_token() {
        let dir = tempfile::tempdir().unwrap();
        let store = CloudStore::new(dir.path());
        let secrets = SecretBox::load_or_create(&dir.path().join("master.key")).unwrap();
        store.ensure_defaults().unwrap();
        std::fs::write(store.token_path(), "app-token-value\n").unwrap();
        assert!(store.provision_token(&secrets).unwrap());
        assert!(!store.token_path().exists());
        let config = store.load().unwrap();
        let blob = config.token_enc.clone().expect("token blob");
        assert_ne!(blob, "app-token-value");
        assert_eq!(secrets.decrypt(&blob).unwrap(), "app-token-value");
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("app-token-value"));
        assert!(!store.provision_token(&secrets).unwrap());
    }

    #[test]
    fn corrupt_config_recovers_from_backup() {
        let dir = tempfile::tempdir().unwrap();
        let store = CloudStore::new(dir.path());
        let config = store.ensure_defaults().unwrap();
        store.save(&config).unwrap();
        std::fs::write(store.config_path(), b"{ broken").unwrap();
        let recovered = store.load().unwrap();
        assert_eq!(recovered.db_name, DEFAULT_DB_NAME);
    }
}

use crate::application::audit::AuditService;
use crate::application::cloud_sync::CloudSyncService;
use crate::application::metrics::MetricsService;
use crate::application::pool::PoolManager;
use crate::application::profiles::ProfileService;
use crate::application::sharing::service::SharingService;
use crate::application::terminal::TerminalManager;
use crate::infrastructure::crypto::SecretBox;
use crate::infrastructure::storage::Storage;
use crate::ssh::KnownHostsStore;
use std::path::Path;
use std::sync::Arc;

pub struct AppState {
    pub storage: Arc<Storage>,
    pub audit: Arc<AuditService>,
    pub profiles: Arc<ProfileService>,
    pub sharing: Arc<SharingService>,
    pub pools: Arc<PoolManager>,
    pub terminals: Arc<TerminalManager>,
    pub alerts: Arc<crate::application::alerts::AlertsService>,
    pub metrics: Arc<MetricsService>,
    pub cloud: Arc<CloudSyncService>,
}

impl AppState {
    pub fn new(storage: Arc<Storage>, secrets: Arc<SecretBox>, data_dir: &Path) -> Self {
        let audit = Arc::new(AuditService::new(storage.clone()));
        let profiles = Arc::new(ProfileService::new(storage.clone(), secrets.clone()));
        let sharing = Arc::new(SharingService::new(
            profiles.clone(),
            storage.clone(),
            audit.clone(),
        ));
        let known_hosts = Arc::new(KnownHostsStore::new(storage.clone()));
        let pools = Arc::new(PoolManager::new(
            profiles.clone(),
            known_hosts.clone(),
            audit.clone(),
        ));
        let cloud = CloudSyncService::new(data_dir, storage.clone(), secrets);

        Self {
            storage,
            audit: audit.clone(),
            profiles,
            sharing,
            pools,
            terminals: Arc::new(TerminalManager::new(audit)),
            alerts: Arc::new(crate::application::alerts::AlertsService::new()),
            metrics: Arc::new(MetricsService::new()),
            cloud,
        }
    }
}

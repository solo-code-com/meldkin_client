//! Persistent local state store for `config.json`, `roots.json`, and `skills.json`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::paths::{AppPaths, PathError};
use crate::security::atomic_io::write_file_atomic;
use crate::security::path_guard::{PathGuard, PathGuardError, RootEntry};
use crate::tools::skill_tools::{load_skills_for_app, LoadedSkill};
use crate::tools::ToolContext;

/// Default WebSocket relay endpoint.
pub const DEFAULT_RELAY_URL: &str = "wss://mcp.meldkin.com/ws/client";
/// Public MCP endpoint displayed in the local dashboard.
pub const DEFAULT_MCP_ENDPOINT: &str = "https://mcp.meldkin.com/mcp";

/// Errors returned by [`StateStore`].
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(transparent)]
    AppPath(#[from] PathError),
    #[error(transparent)]
    PathGuard(#[from] PathGuardError),
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Persistent desktop configuration stored in `config.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopConfig {
    #[serde(default = "default_relay_url")]
    pub relay_url: String,
    #[serde(default = "default_device_id")]
    pub device_id: String,
    #[serde(default = "default_device_name")]
    pub device_name: String,
    #[serde(default)]
    pub device_token: String,
    #[serde(default)]
    pub skill_catalog_dirs: Vec<PathBuf>,
    #[serde(default = "default_smart_skill_enabled")]
    pub smart_skill_enabled: bool,
}

fn default_smart_skill_enabled() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredDesktopConfig {
    #[serde(default = "default_relay_url")]
    pub relay_url: String,
    #[serde(default = "default_device_id")]
    pub device_id: String,
    #[serde(default = "default_device_name")]
    pub device_name: String,
    #[serde(default)]
    pub device_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_token_dpapi: Option<String>,
    #[serde(default)]
    pub skill_catalog_dirs: Vec<PathBuf>,
    #[serde(default = "default_smart_skill_enabled")]
    pub smart_skill_enabled: bool,
}

impl Default for StoredDesktopConfig {
    fn default() -> Self {
        Self {
            relay_url: default_relay_url(),
            device_id: default_device_id(),
            device_name: default_device_name(),
            device_token: String::new(),
            device_token_dpapi: None,
            skill_catalog_dirs: discover_skill_catalog_dirs(None),
            smart_skill_enabled: default_smart_skill_enabled(),
        }
    }
}

fn to_stored(cfg: &DesktopConfig) -> StoredDesktopConfig {
    let (device_token, device_token_dpapi) = if cfg!(windows) && !cfg.device_token.trim().is_empty()
    {
        let target = crate::security::wincred::credential_target(&cfg.device_id);
        if crate::security::wincred::write_secret(&target, cfg.device_token.as_bytes()) {
            (String::new(), None)
        } else if let Some(blob) =
            crate::security::dpapi::protect_secret(cfg.device_token.as_bytes())
        {
            (
                String::new(),
                Some(base64::engine::general_purpose::STANDARD.encode(blob)),
            )
        } else {
            (cfg.device_token.clone(), None)
        }
    } else {
        (cfg.device_token.clone(), None)
    };

    StoredDesktopConfig {
        relay_url: cfg.relay_url.clone(),
        device_id: cfg.device_id.clone(),
        device_name: cfg.device_name.clone(),
        device_token,
        device_token_dpapi,
        skill_catalog_dirs: cfg.skill_catalog_dirs.clone(),
        smart_skill_enabled: cfg.smart_skill_enabled,
    }
}

fn bytes_to_token_string(plain: Vec<u8>) -> Option<String> {
    match String::from_utf8(plain) {
        Ok(value) => Some(value),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            None
        }
    }
}

fn from_stored(stored: StoredDesktopConfig) -> DesktopConfig {
    let device_token = if stored.device_token.is_empty() {
        let keychain_token = if cfg!(windows) {
            let target = crate::security::wincred::credential_target(&stored.device_id);
            crate::security::wincred::read_secret(&target).and_then(bytes_to_token_string)
        } else {
            None
        };

        if let Some(token) = keychain_token {
            token
        } else if let Some(ref encoded) = stored.device_token_dpapi {
            base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .ok()
                .and_then(|blob| crate::security::dpapi::unprotect_secret(&blob))
                .and_then(bytes_to_token_string)
                .unwrap_or_default()
        } else {
            String::new()
        }
    } else {
        stored.device_token
    };

    DesktopConfig {
        relay_url: stored.relay_url,
        device_id: stored.device_id,
        device_name: stored.device_name,
        device_token,
        skill_catalog_dirs: stored.skill_catalog_dirs,
        smart_skill_enabled: stored.smart_skill_enabled,
    }
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            relay_url: default_relay_url(),
            device_id: default_device_id(),
            device_name: default_device_name(),
            device_token: String::new(),
            skill_catalog_dirs: discover_skill_catalog_dirs(None),
            smart_skill_enabled: true,
        }
    }
}

/// Discovers existing `skills-catalog` directories in priority order:
/// `<exe_dir>/skills-catalog`, `./skills-catalog`, `<data_dir>/skills-catalog`,
/// deduplicating canonical paths.
pub fn discover_skill_catalog_dirs(data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("skills-catalog"));
        }
    }
    candidates.push(PathBuf::from("skills-catalog"));
    if let Some(dir) = data_dir {
        candidates.push(dir.join("skills-catalog"));
    }

    let mut seen = HashSet::new();
    let mut resolved = Vec::new();
    for candidate in candidates {
        if candidate.is_dir() {
            let key = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if seen.insert(key) {
                resolved.push(candidate);
            }
        }
    }
    resolved
}

fn default_relay_url() -> String {
    DEFAULT_RELAY_URL.to_owned()
}

fn default_device_id() -> String {
    Uuid::new_v4().to_string()
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "meldkin-desktop".to_owned())
}

/// Sanitized view of [`DesktopConfig`] exposed to the Local Dashboard API.
/// Never returns the raw `device_token`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopConfigView {
    pub relay_url: String,
    pub device_id: String,
    pub device_name: String,
    pub has_device_token: bool,
    pub token_hint: Option<String>,
    pub skill_catalog_dirs: Vec<PathBuf>,
    pub smart_skill_enabled: bool,
    pub endpoint_url: String,
}

impl DesktopConfig {
    /// Converts into a redacted [`DesktopConfigView`] safe for UI display.
    pub fn to_view(&self) -> DesktopConfigView {
        let trimmed = self.device_token.trim();
        let has_device_token = !trimmed.is_empty();
        let token_hint = if has_device_token {
            let chars: Vec<char> = trimmed.chars().collect();
            let suffix: String = chars
                .iter()
                .rev()
                .take(4.min(chars.len()))
                .copied()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            Some(format!("...{suffix}"))
        } else {
            None
        };

        DesktopConfigView {
            relay_url: self.relay_url.clone(),
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            has_device_token,
            token_hint,
            skill_catalog_dirs: self.skill_catalog_dirs.clone(),
            smart_skill_enabled: self.smart_skill_enabled,
            endpoint_url: DEFAULT_MCP_ENDPOINT.to_owned(),
        }
    }
}

/// Partial update payload accepted by `POST /api/config`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConfigUpdate {
    pub relay_url: Option<String>,
    pub device_name: Option<String>,
    pub device_token: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
    pub skill_catalog_dirs: Option<Vec<PathBuf>>,
    pub smart_skill_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct StoredRootEntry {
    id: String,
    path: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RootsFile {
    #[serde(default)]
    roots: Vec<StoredRootEntry>,
}

/// Persistent enabled skill IDs stored in `AppPaths::skills_state_path()`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkillsState {
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub enabled_skill_ids: HashSet<String>,
}

/// Thread-safe store managing local config, roots, skills, and live [`ToolContext`] reloads.
pub struct StateStore {
    paths: AppPaths,
    config: RwLock<DesktopConfig>,
    roots: RwLock<Vec<RootEntry>>,
    skills_state: RwLock<SkillsState>,
    tool_ctx: Arc<ToolContext>,
    config_tx: watch::Sender<u64>,
    status_tx: watch::Sender<u64>,
    pair_recovery_tx: watch::Sender<u64>,
    token_epoch: std::sync::atomic::AtomicU64,
    roots_revision: std::sync::atomic::AtomicU64,
    config_revision: std::sync::atomic::AtomicU64,
    pair_recovery_lock: std::sync::Mutex<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairResolution {
    Confirm,
    Rollback,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageCallbackOutcome {
    ConfigChanged,
    LegacyCommitted,
    Staged(PendingPairRecovery),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingPairRecovery {
    pub pair_id: String,
    pub device_id: String,
    pub relay_url: String,
    pub new_token: String,
    pub prev_token: String,
}

fn protected_paths_for(paths: &AppPaths) -> Vec<PathBuf> {
    vec![
        paths.project_memory_dir(),
        paths.inbox_dir(),
        paths.config_path(),
        paths.roots_path(),
        paths.skills_state_path(),
        paths.inbox_state_path(),
        paths.audit_log_path(),
        paths.skill_packs_dir(),
        paths.skill_packs_manifest_path(),
        paths.pending_pair_recovery_path(),
    ]
}

impl StateStore {
    /// Loads `config.json`, `roots.json`, and `skills.json` from `paths` (creating defaults if missing).
    pub fn load_or_init(paths: AppPaths) -> Result<Arc<Self>, ConfigError> {
        paths.ensure_dirs()?;

        let stored: StoredDesktopConfig = read_json_or_default(&paths.config_path())?;
        let legacy_plaintext_on_windows = cfg!(windows) && !stored.device_token.is_empty();
        let mut config = from_stored(stored);
        let mut config_dirty = !paths.config_path().exists() || legacy_plaintext_on_windows;
        if config.device_id.trim().is_empty() {
            config.device_id = default_device_id();
            config_dirty = true;
        }
        if config.relay_url.trim().is_empty() {
            config.relay_url = default_relay_url();
            config_dirty = true;
        }
        if config.device_name.trim().is_empty() {
            config.device_name = default_device_name();
            config_dirty = true;
        }
        if config.skill_catalog_dirs.is_empty() {
            let discovered = discover_skill_catalog_dirs(Some(paths.data_dir()));
            if !discovered.is_empty() {
                config.skill_catalog_dirs = discovered;
                config_dirty = true;
            }
        }
        if config_dirty {
            save_config(&paths.config_path(), &config)?;
        }

        let roots_file: RootsFile = read_json_or_default(&paths.roots_path())?;
        let valid_roots: Vec<RootEntry> = roots_file
            .roots
            .into_iter()
            .filter(|r| r.path.is_dir())
            .map(|r| RootEntry {
                id: r.id,
                path: r.path,
            })
            .collect();
        let guard =
            PathGuard::with_protected_paths(valid_roots.clone(), protected_paths_for(&paths))?;
        let persisted_roots = guard.roots().to_vec();

        let skills_state: SkillsState = read_json_or_default(&paths.skills_state_path())?;
        let overrides = if skills_state.initialized {
            Some(&skills_state.enabled_skill_ids)
        } else {
            None
        };
        let eff_dirs = effective_skill_dirs(&paths, &config.skill_catalog_dirs);
        let loaded_skills = load_skills_for_app(&paths, &eff_dirs, overrides);

        let tool_ctx = Arc::new(ToolContext::new(paths.clone(), guard, loaded_skills));
        tool_ctx.set_smart_skill_enabled(config.smart_skill_enabled);
        let (config_tx, _) = watch::channel(0_u64);
        let (status_tx, _) = watch::channel(0_u64);
        let (pair_recovery_tx, _) = watch::channel(0_u64);

        Ok(Arc::new(Self {
            paths,
            config: RwLock::new(config),
            roots: RwLock::new(persisted_roots),
            skills_state: RwLock::new(skills_state),
            tool_ctx,
            config_tx,
            status_tx,
            pair_recovery_tx,
            token_epoch: std::sync::atomic::AtomicU64::new(0),
            roots_revision: std::sync::atomic::AtomicU64::new(0),
            config_revision: std::sync::atomic::AtomicU64::new(0),
            pair_recovery_lock: std::sync::Mutex::new(()),
        }))
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn token_epoch(&self) -> u64 {
        self.token_epoch.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Monotonically incremented whenever workspace roots are added or removed.
    pub fn roots_revision(&self) -> u64 {
        self.roots_revision
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Monotonically incremented whenever `config.json` changes.
    pub fn config_revision(&self) -> u64 {
        self.config_revision
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn tool_context(&self) -> Arc<ToolContext> {
        Arc::clone(&self.tool_ctx)
    }

    pub fn subscribe_config(&self) -> watch::Receiver<u64> {
        self.config_tx.subscribe()
    }

    pub fn subscribe_status(&self) -> watch::Receiver<u64> {
        self.status_tx.subscribe()
    }

    pub fn subscribe_pair_recovery(&self) -> watch::Receiver<u64> {
        self.pair_recovery_tx.subscribe()
    }

    fn notify_pair_recovery_changed(&self) {
        let next = self.pair_recovery_tx.borrow().wrapping_add(1);
        let _ = self.pair_recovery_tx.send(next);
    }

    pub fn config_snapshot(&self) -> DesktopConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn config_view(&self) -> DesktopConfigView {
        self.config_snapshot().to_view()
    }

    /// Updates `config.json` atomically, preserving existing `device_token` unless
    /// a non-empty token is supplied or `clear_token` is `true`.
    pub fn update_config(&self, update: ConfigUpdate) -> Result<DesktopConfigView, ConfigError> {
        let _recovery_guard = self
            .pair_recovery_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut next = self.config_snapshot();
        let mut catalog_changed = false;
        let mut invalidate_pairing = false;

        if let Some(url) = update.relay_url {
            let trimmed = url.trim().to_owned();
            if trimmed.is_empty()
                || !(trimmed.starts_with("ws://") || trimmed.starts_with("wss://"))
            {
                return Err(ConfigError::Invalid(
                    "relay_url must start with ws:// or wss://".to_owned(),
                ));
            }
            if trimmed != next.relay_url {
                invalidate_pairing = true;
            }
            next.relay_url = trimmed;
        }

        if let Some(name) = update.device_name {
            let trimmed = name.trim().to_owned();
            if trimmed.is_empty() {
                return Err(ConfigError::Invalid(
                    "device_name cannot be empty".to_owned(),
                ));
            }
            next.device_name = trimmed;
        }

        if update.clear_token {
            if cfg!(windows) {
                let _ = crate::security::wincred::delete_secret(
                    &crate::security::wincred::credential_target(&next.device_id),
                );
            }
            next.device_token.zeroize();
            invalidate_pairing = true;
            self.token_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        } else if let Some(mut token) = update.device_token {
            let trimmed = token.trim().to_owned();
            token.zeroize();
            if !trimmed.is_empty() {
                invalidate_pairing = true;
                self.token_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                next.device_token.zeroize();
                next.device_token = trimmed;
            }
        }

        if let Some(dirs) = update.skill_catalog_dirs {
            next.skill_catalog_dirs = dirs;
            catalog_changed = true;
        }

        if let Some(smart) = update.smart_skill_enabled {
            next.smart_skill_enabled = smart;
            self.tool_ctx.set_smart_skill_enabled(smart);
        }

        save_config(&self.paths.config_path(), &next)?;

        {
            let mut guard = self.config.write().unwrap_or_else(|e| e.into_inner());
            *guard = next.clone();
        }

        if invalidate_pairing {
            let path = self.paths.pending_pair_recovery_path();
            if path.exists() && fs::remove_file(path).is_ok() {
                self.notify_pair_recovery_changed();
            }
        }

        if catalog_changed {
            self.reload_skills_from_state(&next.skill_catalog_dirs);
            self.bump_status();
        }

        self.config_revision
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let next_ver = self.config_tx.borrow().wrapping_add(1);
        let _ = self.config_tx.send(next_ver);

        Ok(next.to_view())
    }

    /// Atomically persists `device_token` to `config.json` without notifying `relay_client` yet,
    /// returning the previous token so callers can roll back if two-phase relay confirmation fails.
    pub fn persist_device_token_silent(&self, token: &str) -> Result<String, ConfigError> {
        let mut next = self.config_snapshot();
        let prev = next.device_token.clone();
        next.device_token.zeroize();
        next.device_token = token.trim().to_owned();
        save_config(&self.paths.config_path(), &next)?;
        {
            let mut guard = self.config.write().unwrap_or_else(|e| e.into_inner());
            *guard = next;
        }
        self.token_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(prev)
    }

    /// Atomically verifies under `pair_recovery_lock` that `relay_url`, `device_id`, `device_token`,
    /// and `token_epoch` have not changed since `/api/pair/start`, then either commits a legacy
    /// callback token or persists `pending_pair_recovery.json`.
    pub fn stage_pair_callback(
        &self,
        expected_relay_url: &str,
        expected_device_id: &str,
        expected_prev_token: &str,
        expected_token_epoch: u64,
        pair_id: &str,
        new_token: &str,
    ) -> Result<StageCallbackOutcome, ConfigError> {
        let _guard = self
            .pair_recovery_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur_cfg = self.config_snapshot();
        if cur_cfg.relay_url != expected_relay_url
            || cur_cfg.device_id != expected_device_id
            || cur_cfg.device_token != expected_prev_token
            || self.token_epoch() != expected_token_epoch
        {
            return Ok(StageCallbackOutcome::ConfigChanged);
        }

        if pair_id.is_empty() {
            self.persist_device_token_silent(new_token)?;
            self.notify_config_changed();
            return Ok(StageCallbackOutcome::LegacyCommitted);
        }

        let rec = PendingPairRecovery {
            pair_id: pair_id.to_owned(),
            device_id: cur_cfg.device_id,
            relay_url: cur_cfg.relay_url,
            new_token: new_token.to_owned(),
            prev_token: expected_prev_token.to_owned(),
        };
        save_json_atomic(&self.paths.pending_pair_recovery_path(), &rec)?;
        self.notify_pair_recovery_changed();
        Ok(StageCallbackOutcome::Staged(rec))
    }

    /// Notifies `relay_client` that `config.json` has been committed.
    pub fn notify_config_changed(&self) {
        self.config_revision
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let next_ver = self.config_tx.borrow().wrapping_add(1);
        let _ = self.config_tx.send(next_ver);
    }

    /// Persists a pending pairing recovery record atomically so restarts/timeouts can reconcile safely.
    pub fn save_pending_pair_recovery(&self, rec: &PendingPairRecovery) -> Result<(), ConfigError> {
        let _guard = self
            .pair_recovery_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        save_json_atomic(&self.paths.pending_pair_recovery_path(), rec)?;
        self.notify_pair_recovery_changed();
        Ok(())
    }

    /// Loads any pending pairing recovery record from `DATA_DIR`.
    pub fn load_pending_pair_recovery(&self) -> Option<PendingPairRecovery> {
        let _guard = self
            .pair_recovery_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.load_pending_pair_recovery_unlocked()
    }

    fn load_pending_pair_recovery_unlocked(&self) -> Option<PendingPairRecovery> {
        let path = self.paths.pending_pair_recovery_path();
        if !path.is_file() {
            return None;
        }
        let raw = fs::read_to_string(&path).ok()?;
        serde_json::from_str::<PendingPairRecovery>(&raw).ok()
    }

    /// Atomically verifies `expected` is still the active pending pairing, persists the resolved
    /// `config.json` token, and only deletes `pending_pair_recovery.json` after config persistence succeeds.
    /// Returns `Ok(false)` if a newer pairing superseded `expected` (leaving state untouched).
    pub fn apply_pending_pair_resolution(
        &self,
        expected: &PendingPairRecovery,
        resolution: PairResolution,
    ) -> Result<bool, ConfigError> {
        let _guard = self
            .pair_recovery_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(current) = self.load_pending_pair_recovery_unlocked() else {
            return Ok(false);
        };
        if &current != expected {
            return Ok(false);
        }

        let cur_cfg = self.config_snapshot();
        if cur_cfg.device_id != expected.device_id
            || cur_cfg.relay_url != expected.relay_url
            || cur_cfg.device_token != expected.prev_token
        {
            // Config was modified (relay_url changed, token cleared/replaced) while pairing was pending.
            let path = self.paths.pending_pair_recovery_path();
            if path.exists() {
                let _ = fs::remove_file(path);
            }
            return Ok(false);
        }

        let mut notify = false;
        match resolution {
            PairResolution::Confirm => {
                self.persist_device_token_silent(&expected.new_token)?;
                notify = true;
            }
            PairResolution::Rollback => {
                if self.config_snapshot().device_token != expected.prev_token {
                    self.persist_device_token_silent(&expected.prev_token)?;
                    notify = true;
                }
            }
            PairResolution::Revoke => {
                if !self.config_snapshot().device_token.is_empty() {
                    self.persist_device_token_silent("")?;
                    notify = true;
                }
            }
        }

        // Only remove the recovery file after `persist_device_token_silent` succeeded.
        let path = self.paths.pending_pair_recovery_path();
        if path.exists() {
            fs::remove_file(&path)?;
            self.notify_pair_recovery_changed();
        }
        if notify {
            self.notify_config_changed();
        }
        Ok(true)
    }

    /// Removes any pending pairing recovery record from `DATA_DIR`.
    pub fn clear_pending_pair_recovery(&self) {
        let _guard = self
            .pair_recovery_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if fs::remove_file(self.paths.pending_pair_recovery_path()).is_ok() {
            self.notify_pair_recovery_changed();
        }
    }

    pub fn list_roots(&self) -> Vec<RootEntry> {
        self.roots.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Validates, persists, and hot-reloads a new workspace root.
    pub fn add_root(&self, id: String, path: PathBuf) -> Result<Vec<RootEntry>, ConfigError> {
        let trimmed_id = id.trim().to_owned();
        if trimmed_id.is_empty()
            || !trimmed_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ConfigError::Invalid(
                "root id must be non-empty and contain only [a-zA-Z0-9_-]".to_owned(),
            ));
        }
        if !path.is_dir() {
            return Err(ConfigError::Invalid(format!(
                "root directory does not exist: '{}'",
                path.display()
            )));
        }

        let mut current = self.list_roots();
        if current.iter().any(|r| r.id == trimmed_id) {
            return Err(ConfigError::Invalid(format!(
                "root id '{trimmed_id}' already exists"
            )));
        }
        current.push(RootEntry {
            id: trimmed_id,
            path,
        });

        let guard = PathGuard::with_protected_paths(current, protected_paths_for(&self.paths))?;
        let canonical_roots = guard.roots().to_vec();
        let stored = RootsFile {
            roots: canonical_roots
                .iter()
                .map(|r| StoredRootEntry {
                    id: r.id.clone(),
                    path: r.path.clone(),
                })
                .collect(),
        };
        save_json_atomic(&self.paths.roots_path(), &stored)?;

        {
            let mut roots_lock = self.roots.write().unwrap_or_else(|e| e.into_inner());
            *roots_lock = canonical_roots.clone();
        }
        self.tool_ctx.reload_roots(guard);
        self.roots_revision
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.bump_status();

        Ok(canonical_roots)
    }

    /// Removes a workspace root by ID, persists `roots.json`, and hot-reloads [`ToolContext`].
    pub fn remove_root(&self, id: &str) -> Result<Vec<RootEntry>, ConfigError> {
        let current = self.list_roots();
        let orig_len = current.len();
        let remaining: Vec<RootEntry> = current.into_iter().filter(|r| r.id != id).collect();

        let guard = PathGuard::with_protected_paths(remaining, protected_paths_for(&self.paths))?;
        let canonical_roots = guard.roots().to_vec();
        let stored = RootsFile {
            roots: canonical_roots
                .iter()
                .map(|r| StoredRootEntry {
                    id: r.id.clone(),
                    path: r.path.clone(),
                })
                .collect(),
        };
        save_json_atomic(&self.paths.roots_path(), &stored)?;

        {
            let mut roots_lock = self.roots.write().unwrap_or_else(|e| e.into_inner());
            *roots_lock = canonical_roots.clone();
        }
        self.tool_ctx.reload_roots(guard);
        if canonical_roots.len() != orig_len {
            self.roots_revision
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.bump_status();

        Ok(canonical_roots)
    }

    /// Toggles a skill's enabled state, persists `skills.json`, and hot-reloads [`ToolContext`].
    pub fn toggle_skill(
        &self,
        skill_id: &str,
        enabled: bool,
    ) -> Result<Vec<LoadedSkill>, ConfigError> {
        let snapshot = self.tool_ctx.skills_snapshot();
        if !snapshot.iter().any(|s| s.manifest.id == skill_id) {
            return Err(ConfigError::Invalid(format!(
                "unknown skill id '{skill_id}'"
            )));
        }

        let new_state = {
            let mut state = self.skills_state.write().unwrap_or_else(|e| e.into_inner());
            if !state.initialized {
                state.enabled_skill_ids = snapshot
                    .iter()
                    .filter(|s| s.enabled)
                    .map(|s| s.manifest.id.clone())
                    .collect();
                state.initialized = true;
            }
            if enabled {
                state.enabled_skill_ids.insert(skill_id.to_owned());
            } else {
                state.enabled_skill_ids.remove(skill_id);
            }
            state.clone()
        };

        save_json_atomic(&self.paths.skills_state_path(), &new_state)?;

        let dirs = effective_skill_dirs(&self.paths, &self.config_snapshot().skill_catalog_dirs);
        let reloaded = load_skills_for_app(&self.paths, &dirs, Some(&new_state.enabled_skill_ids));
        self.tool_ctx.reload_skills(reloaded.clone());
        self.bump_status();

        Ok(reloaded)
    }

    /// Reloads skills from disk (including `skills-packs/`) and notifies status listeners.
    pub fn refresh_skills_from_disk(&self) {
        let dirs = self.config_snapshot().skill_catalog_dirs;
        self.reload_skills_from_state(&dirs);
        self.bump_status();
    }

    fn reload_skills_from_state(&self, dirs: &[PathBuf]) {
        let state = self.skills_state.read().unwrap_or_else(|e| e.into_inner());
        let overrides = if state.initialized {
            Some(&state.enabled_skill_ids)
        } else {
            None
        };
        let eff_dirs = effective_skill_dirs(&self.paths, dirs);
        let reloaded = load_skills_for_app(&self.paths, &eff_dirs, overrides);
        self.tool_ctx.reload_skills(reloaded);
    }

    fn bump_status(&self) {
        let next = self.status_tx.borrow().wrapping_add(1);
        let _ = self.status_tx.send(next);
    }
}

fn effective_skill_dirs(paths: &AppPaths, dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = dirs.to_vec();
    let packs = paths.skill_packs_dir();
    if !out.contains(&packs) {
        out.push(packs);
    }
    out
}

fn read_json_or_default<T>(path: &Path) -> Result<T, ConfigError>
where
    T: Default + for<'de> Deserialize<'de>,
{
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(T::default());
    }
    Ok(serde_json::from_str(&raw)?)
}

fn save_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), ConfigError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_file_atomic(path, &bytes)?;
    Ok(())
}

fn save_config(path: &Path, cfg: &DesktopConfig) -> Result<(), ConfigError> {
    let stored = to_stored(cfg);
    save_json_atomic(path, &stored)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_or_init_generates_uuid_and_preserves_token_on_empty_update() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let store = StateStore::load_or_init(paths.clone()).expect("load_or_init");

        let view = store.config_view();
        assert_eq!(view.relay_url, DEFAULT_RELAY_URL);
        assert!(Uuid::parse_str(&view.device_id).is_ok());
        assert!(!view.has_device_token);
        assert!(view.token_hint.is_none());
        assert!(paths.config_path().is_file());

        // Set a token.
        let view = store
            .update_config(ConfigUpdate {
                device_token: Some("tok_secret_9876".to_owned()),
                ..Default::default()
            })
            .expect("set token");
        assert!(view.has_device_token);
        assert_eq!(view.token_hint.as_deref(), Some("...9876"));

        // Empty token update must preserve existing token.
        let view = store
            .update_config(ConfigUpdate {
                device_name: Some("workstation-2".to_owned()),
                device_token: Some("   ".to_owned()),
                ..Default::default()
            })
            .expect("preserve token");
        assert!(view.has_device_token);
        assert_eq!(view.device_name, "workstation-2");
        assert_eq!(store.config_snapshot().device_token, "tok_secret_9876");

        // Explicit clear_token clears it.
        let view = store
            .update_config(ConfigUpdate {
                clear_token: true,
                ..Default::default()
            })
            .expect("clear token");
        assert!(!view.has_device_token);
        assert!(view.token_hint.is_none());
    }

    #[test]
    fn add_remove_root_and_toggle_skill_persist_and_reload() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ws = tmp.path().join("repo-a");
        let catalog = tmp.path().join("skills");
        let skill_dir = catalog.join("demo-skill");
        fs::create_dir_all(&ws).expect("ws");
        fs::create_dir_all(&skill_dir).expect("skill_dir");
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: Demo Skill\ndescription: Test skill\n---\n\nHello.\n",
        )
        .expect("SKILL.md");

        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let store = StateStore::load_or_init(paths.clone()).expect("load");
        store
            .update_config(ConfigUpdate {
                skill_catalog_dirs: Some(vec![catalog]),
                ..Default::default()
            })
            .expect("set catalog");

        let roots = store
            .add_root("repo-a".to_owned(), ws.clone())
            .expect("add");
        assert_eq!(roots.len(), 1);
        assert_eq!(store.tool_context().roots_and_skills_counts(), (1, 0));

        let skills = store.toggle_skill("demo-skill", true).expect("toggle on");
        assert_eq!(skills.len(), 1);
        assert!(skills[0].enabled);
        assert_eq!(store.tool_context().roots_and_skills_counts(), (1, 1));
        assert!(paths.skills_state_path().is_file());

        // Reload fresh StateStore from disk and verify persistence.
        let store2 = StateStore::load_or_init(paths).expect("reload");
        assert_eq!(store2.list_roots().len(), 1);
        assert_eq!(store2.tool_context().roots_and_skills_counts(), (1, 1));

        let remaining = store2.remove_root("repo-a").expect("remove");
        assert!(remaining.is_empty());
        assert_eq!(store2.tool_context().roots_and_skills_counts(), (0, 1));
    }

    #[test]
    fn repo_curated_skills_catalog_loads_cleanly_and_stays_under_payload_cap() {
        let repo_catalog = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("skills-catalog");
        assert!(
            repo_catalog.is_dir(),
            "repo skills-catalog must exist at {}",
            repo_catalog.display()
        );

        let loaded = crate::tools::skill_tools::load_skills(&[repo_catalog], None);
        assert_eq!(
            loaded.len(),
            65,
            "expected 2 original + 63 curated MIT skills"
        );

        let default_enabled: Vec<&str> = loaded
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.manifest.id.as_str())
            .collect();
        assert_eq!(default_enabled.len(), 8);

        let list_val = crate::tools::skill_tools::list_skills(&loaded);
        let serialized = serde_json::to_string(&list_val).expect("serialize");
        assert!(
            serialized.len() < 15_000,
            "list_skills default payload ({} bytes) should be compact well under 150 KB",
            serialized.len()
        );
    }

    #[test]
    fn discover_skill_catalog_dirs_finds_data_dir_and_deduplicates() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cat = tmp.path().join("skills-catalog");
        fs::create_dir_all(&cat).expect("create skills-catalog");

        let found = discover_skill_catalog_dirs(Some(tmp.path()));
        let canon_cat = fs::canonicalize(&cat).expect("canon");
        assert!(found
            .iter()
            .any(|p| fs::canonicalize(p).ok().as_ref() == Some(&canon_cat)));
    }

    #[test]
    fn mcp_tools_block_project_memory_even_when_data_dir_overlaps_root() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ws = tmp.path().join("workspace");
        let data_dir = ws.join("meldkin-data");
        fs::create_dir_all(ws.join("src")).expect("src");
        fs::write(ws.join("src/main.rs"), "fn main() {}\n").expect("main.rs");

        let paths = AppPaths::from_data_dir(&data_dir);
        let store = StateStore::load_or_init(paths.clone()).expect("load");
        store
            .add_root("ws".to_owned(), ws.clone())
            .expect("add overlapping root");

        let canon_ws = fs::canonicalize(&ws).expect("canon");
        let saved = crate::project_memory::save_project_memory(
            &paths,
            "ws",
            &canon_ws,
            crate::project_memory::ProjectMemoryInput {
                current_work: "TOP_SECRET_MEMORY_MARKER".to_owned(),
                ..Default::default()
            },
        )
        .expect("save memory");
        assert!(saved.exists);

        let pm_file = crate::project_memory::memory_file_path(&paths, "ws", &canon_ws);
        let canon_pm = fs::canonicalize(&pm_file).expect("canon pm");
        let rel_pm = canon_pm
            .strip_prefix(&canon_ws)
            .expect("pm inside ws")
            .to_string_lossy()
            .replace('\\', "/");

        let ctx = store.tool_context();
        let guard = ctx.guard_snapshot();

        // Direct read_file and list_dir must block/hide project_memory.
        let read_err = crate::tools::fs_tools::read_file(&guard, "ws", &rel_pm, None)
            .expect_err("must block direct read of project_memory");
        assert!(matches!(
            read_err,
            crate::tools::ToolError::PathGuard(PathGuardError::SensitivePathBlocked(_))
        ));

        let dir_list =
            crate::tools::fs_tools::list_dir(&guard, "ws", Some("meldkin-data"), None).expect("ld");
        let names: Vec<&str> = dir_list["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(!names.contains(&"project_memory"));

        // find_files and search_code must not return project_memory contents.
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let found =
            crate::tools::search_tools::find_files(&guard, "ws", "*", None, None, None, &cancel)
                .expect("find_files");
        let files: Vec<&str> = found["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(files.contains(&"src/main.rs"));
        assert!(!files.iter().any(|f| f.contains("project_memory")));

        let hits = crate::tools::search_tools::search_code(
            &guard,
            "ws",
            "TOP_SECRET_MEMORY_MARKER",
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            &cancel,
        )
        .expect("search_code");
        assert!(hits["matches"].as_array().expect("hits").is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn device_token_is_protected_on_disk_and_reloads() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let store = StateStore::load_or_init(paths.clone()).expect("load_or_init");
        let device_id = store.config_snapshot().device_id;

        let tok_val = "tok_dpapi_test91";
        store
            .update_config(ConfigUpdate {
                device_token: Some(tok_val.to_owned()),
                ..Default::default()
            })
            .expect("update_config");

        let raw = fs::read_to_string(paths.config_path()).expect("read config.json");
        assert!(
            !raw.contains(tok_val),
            "config.json must not contain plaintext device_token on Windows"
        );
        assert!(
            raw.contains("device_token_dpapi")
                || crate::security::wincred::read_secret(
                    &crate::security::wincred::credential_target(&device_id),
                ) == Some(tok_val.as_bytes().to_vec()),
            "token must be protected via DPAPI or Windows Credential Manager"
        );

        let reloaded = StateStore::load_or_init(paths).expect("reload");
        assert_eq!(reloaded.config_snapshot().device_token, tok_val);

        let _ = crate::security::wincred::delete_secret(
            &crate::security::wincred::credential_target(&device_id),
        );
    }

    #[test]
    fn legacy_plaintext_config_loads_and_preserves_device_token() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        paths.ensure_dirs().expect("ensure_dirs");

        let legacy_json = serde_json::json!({
            "relay_url": DEFAULT_RELAY_URL,
            "device_id": "11111111-1111-1111-1111-111111111111",
            "device_name": "legacy-host",
            "device_token": "tok_legacy_plaintext_123",
            "skill_catalog_dirs": [],
            "smart_skill_enabled": true
        });
        fs::write(
            paths.config_path(),
            serde_json::to_vec_pretty(&legacy_json).expect("json"),
        )
        .expect("write legacy config.json");

        let store = StateStore::load_or_init(paths.clone()).expect("load legacy");
        assert_eq!(
            store.config_snapshot().device_token,
            "tok_legacy_plaintext_123"
        );

        #[cfg(windows)]
        {
            let device_id = "11111111-1111-1111-1111-111111111111";
            let migrated_raw =
                fs::read_to_string(paths.config_path()).expect("read migrated config.json");
            assert!(!migrated_raw.contains("tok_legacy_plaintext_123"));
            assert!(
                migrated_raw.contains("device_token_dpapi")
                    || crate::security::wincred::read_secret(
                        &crate::security::wincred::credential_target(device_id),
                    ) == Some(b"tok_legacy_plaintext_123".to_vec()),
            );

            let reloaded = StateStore::load_or_init(paths).expect("reload legacy");
            assert_eq!(
                reloaded.config_snapshot().device_token,
                "tok_legacy_plaintext_123"
            );

            let _ = crate::security::wincred::delete_secret(
                &crate::security::wincred::credential_target(device_id),
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_keychain_clear_removes_credential() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let store = StateStore::load_or_init(paths).expect("load_or_init");
        let target =
            crate::security::wincred::credential_target(&store.config_snapshot().device_id);

        let tok = "tok_keychain_clr";
        store
            .update_config(ConfigUpdate {
                device_token: Some(tok.to_owned()),
                ..Default::default()
            })
            .expect("set token");
        assert_eq!(
            crate::security::wincred::read_secret(&target),
            Some(tok.as_bytes().to_vec())
        );

        store
            .update_config(ConfigUpdate {
                clear_token: true,
                ..Default::default()
            })
            .expect("clear token");
        assert_eq!(crate::security::wincred::read_secret(&target), None);
        assert!(store.config_snapshot().device_token.is_empty());
    }
}

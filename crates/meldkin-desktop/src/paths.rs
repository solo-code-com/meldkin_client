//! Application data directory resolution (`MELDKIN_HOME` or OS data dir).

use std::path::{Path, PathBuf};

use directories::BaseDirs;
use thiserror::Error;

/// Errors returned while resolving or creating application directories.
#[derive(Debug, Error)]
pub enum PathError {
    #[error("unable to determine OS application data directory")]
    MissingBaseDir,
    #[error("failed to create directory '{path}': {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Resolved data directory paths for `meldkin-desktop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    data_dir: PathBuf,
}

impl AppPaths {
    /// Resolves `DATA_DIR` from `MELDKIN_HOME` env var or OS user data dir (`%APPDATA%\Meldkin`).
    pub fn resolve() -> Result<Self, PathError> {
        if let Some(home) = std::env::var_os("MELDKIN_HOME") {
            if !home.is_empty() {
                return Ok(Self {
                    data_dir: PathBuf::from(home),
                });
            }
        }

        let base = BaseDirs::new().ok_or(PathError::MissingBaseDir)?;
        Ok(Self {
            data_dir: base.data_dir().join("Meldkin"),
        })
    }

    /// Creates an `AppPaths` rooted at an explicit directory (useful for tests).
    pub fn from_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn roots_path(&self) -> PathBuf {
        self.data_dir.join("roots.json")
    }

    pub fn skills_state_path(&self) -> PathBuf {
        self.data_dir.join("skills.json")
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.data_dir.join("audit.jsonl")
    }

    pub fn inbox_dir(&self) -> PathBuf {
        self.data_dir.join("inbox")
    }

    pub fn inbox_state_path(&self) -> PathBuf {
        self.data_dir.join("inbox_state.json")
    }

    pub fn project_memory_dir(&self) -> PathBuf {
        self.data_dir.join("project_memory")
    }

    pub fn skill_packs_dir(&self) -> PathBuf {
        self.data_dir.join("skills-packs")
    }

    pub fn skill_packs_manifest_path(&self) -> PathBuf {
        self.data_dir.join("skill_packs.json")
    }

    pub fn pending_pair_recovery_path(&self) -> PathBuf {
        self.data_dir.join("pending_pair_recovery.json")
    }

    /// Ensures `data_dir`, `inbox_dir`, and `skills-packs` exist on disk.
    pub fn ensure_dirs(&self) -> Result<(), PathError> {
        for dir in [&self.data_dir, &self.inbox_dir(), &self.skill_packs_dir()] {
            std::fs::create_dir_all(dir).map_err(|source| PathError::CreateDir {
                path: dir.clone(),
                source,
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn resolve_uses_meldkin_home_override() {
        let _guard = ENV_LOCK.lock().expect("lock env");
        let prev = std::env::var_os("MELDKIN_HOME");
        let tmp = tempfile::tempdir().expect("tempdir");
        std::env::set_var("MELDKIN_HOME", tmp.path());

        let resolved = AppPaths::resolve().expect("resolve with MELDKIN_HOME");
        assert_eq!(resolved.data_dir(), tmp.path());

        match prev {
            Some(val) => std::env::set_var("MELDKIN_HOME", val),
            None => std::env::remove_var("MELDKIN_HOME"),
        }
    }

    #[test]
    fn helper_paths_and_ensure_dirs_work() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let custom_root = tmp.path().join("meldkin-data");
        let paths = AppPaths::from_data_dir(&custom_root);

        assert_eq!(paths.config_path(), custom_root.join("config.json"));
        assert_eq!(paths.roots_path(), custom_root.join("roots.json"));
        assert_eq!(paths.skills_state_path(), custom_root.join("skills.json"));
        assert_eq!(paths.audit_log_path(), custom_root.join("audit.jsonl"));
        assert_eq!(paths.inbox_dir(), custom_root.join("inbox"));

        paths.ensure_dirs().expect("ensure dirs");
        assert!(paths.data_dir().is_dir());
        assert!(paths.inbox_dir().is_dir());
    }
}

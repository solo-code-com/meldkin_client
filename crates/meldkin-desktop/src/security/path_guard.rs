//! Workspace root validation, symlink escape prevention, and sensitive file blocklist.

use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Configured workspace root entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootEntry {
    pub id: String,
    pub path: PathBuf,
}

/// Errors returned by [`PathGuard`].
#[derive(Debug, Error)]
pub enum PathGuardError {
    #[error("unknown workspace root '{0}'")]
    UnknownRoot(String),
    #[error("workspace root '{0}' is not permitted by request scope")]
    RootNotAllowed(String),
    #[error("invalid relative path '{0}': traversal or absolute paths are forbidden")]
    InvalidRelativePath(String),
    #[error("access denied to sensitive path '{0}'")]
    SensitivePathBlocked(String),
    #[error("path '{0}' escapes allowed workspace root")]
    SymlinkEscape(String),
    #[error("failed to resolve path '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Enforces root containment, symlink escape checks, and sensitive-file blocking.
#[derive(Debug, Clone)]
pub struct PathGuard {
    roots: Vec<RootEntry>,
    protected_paths: Vec<PathBuf>,
}

fn canonicalize_protected_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

impl PathGuard {
    /// Creates a [`PathGuard`] by canonicalizing each configured root directory.
    pub fn new(roots: Vec<RootEntry>) -> Result<Self, PathGuardError> {
        Self::with_protected_paths(roots, Vec::new())
    }

    /// Creates a [`PathGuard`] that also blocks access to `protected_paths`
    /// (for example `DATA_DIR/project_memory`) even if they overlap a root.
    pub fn with_protected_paths(
        roots: Vec<RootEntry>,
        protected_paths: Vec<PathBuf>,
    ) -> Result<Self, PathGuardError> {
        let mut canonical_roots = Vec::with_capacity(roots.len());
        for entry in roots {
            let canonical =
                std::fs::canonicalize(&entry.path).map_err(|source| PathGuardError::Io {
                    path: entry.path.clone(),
                    source,
                })?;
            canonical_roots.push(RootEntry {
                id: entry.id,
                path: canonical,
            });
        }
        let canonical_protected = protected_paths
            .into_iter()
            .map(|p| canonicalize_protected_path(&p))
            .collect();
        Ok(Self {
            roots: canonical_roots,
            protected_paths: canonical_protected,
        })
    }

    /// Returns `true` if `candidate` falls inside any protected internal path.
    pub fn is_protected_path(&self, candidate: &Path) -> bool {
        if self.protected_paths.is_empty() {
            return false;
        }
        let resolved = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        self.protected_paths
            .iter()
            .any(|protected| resolved.starts_with(protected))
    }

    /// Returns relative POSIX paths of all protected internal paths located under `root_canon`.
    pub fn protected_relative_paths_under(&self, root_canon: &Path) -> Vec<String> {
        let mut out = Vec::new();
        for protected in &self.protected_paths {
            if let Ok(rel) = protected.strip_prefix(root_canon) {
                let norm = rel.to_string_lossy().replace('\\', "/");
                if !norm.is_empty() {
                    out.push(norm);
                }
            }
        }
        out
    }

    /// Returns all configured canonicalized roots.
    pub fn roots(&self) -> &[RootEntry] {
        &self.roots
    }

    /// Returns configured roots filtered by `allowed_roots` if provided.
    pub fn visible_roots<'a>(&'a self, allowed_roots: Option<&'a [String]>) -> Vec<&'a RootEntry> {
        match allowed_roots {
            Some(allowed) => self
                .roots
                .iter()
                .filter(|r| allowed.iter().any(|id| id == &r.id))
                .collect(),
            None => self.roots.iter().collect(),
        }
    }

    /// Resolves a root entry by ID, enforcing optional `allowed_roots` intersection.
    pub fn resolve_root(
        &self,
        root_id: &str,
        allowed_roots: Option<&[String]>,
    ) -> Result<&RootEntry, PathGuardError> {
        if let Some(allowed) = allowed_roots {
            if !allowed.iter().any(|id| id == root_id) {
                return Err(PathGuardError::RootNotAllowed(root_id.to_owned()));
            }
        }
        self.roots
            .iter()
            .find(|r| r.id == root_id)
            .ok_or_else(|| PathGuardError::UnknownRoot(root_id.to_owned()))
    }

    /// Resolves `rel_path` under `root_id`, blocking traversal, symlink escapes, and sensitive files.
    pub fn resolve_path(
        &self,
        root_id: &str,
        rel_path: &str,
        allowed_roots: Option<&[String]>,
    ) -> Result<PathBuf, PathGuardError> {
        let root = self.resolve_root(root_id, allowed_roots)?;
        let resolved = resolve_path_in_dir(&root.path, rel_path)?;
        if self.is_protected_path(&resolved) {
            return Err(PathGuardError::SensitivePathBlocked(rel_path.to_owned()));
        }
        Ok(resolved)
    }
}

/// Resolves `rel_path` inside an already-canonicalized `base_dir`, enforcing
/// traversal, symlink escape, and sensitive-file blocklist checks.
pub fn resolve_path_in_dir(base_dir: &Path, rel_path: &str) -> Result<PathBuf, PathGuardError> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return Err(PathGuardError::InvalidRelativePath(rel_path.to_owned()));
    }

    let rel = Path::new(trimmed);
    for comp in rel.components() {
        match comp {
            Component::CurDir | Component::Normal(_) => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PathGuardError::InvalidRelativePath(rel_path.to_owned()));
            }
        }
    }

    if is_sensitive_relative_path(rel) {
        return Err(PathGuardError::SensitivePathBlocked(rel_path.to_owned()));
    }

    let canonical_base = std::fs::canonicalize(base_dir).map_err(|source| PathGuardError::Io {
        path: base_dir.to_path_buf(),
        source,
    })?;
    let candidate = canonical_base.join(rel);
    let canonical_target =
        std::fs::canonicalize(&candidate).map_err(|source| PathGuardError::Io {
            path: candidate,
            source,
        })?;

    if !canonical_target.starts_with(&canonical_base) {
        return Err(PathGuardError::SymlinkEscape(rel_path.to_owned()));
    }

    if let Ok(canonical_rel) = canonical_target.strip_prefix(&canonical_base) {
        if is_sensitive_relative_path(canonical_rel) {
            return Err(PathGuardError::SensitivePathBlocked(rel_path.to_owned()));
        }
    }

    Ok(canonical_target)
}

/// Checks whether a relative path targets a sensitive file or directory.
/// Case-insensitive on ASCII characters to protect Windows hosts as well.
pub fn is_sensitive_relative_path(rel_path: &Path) -> bool {
    let components: Vec<String> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();

    if components.is_empty() {
        return false;
    }

    for comp in &components {
        if comp == ".git" || matches!(comp.as_str(), ".ssh" | ".gnupg" | ".aws") {
            return true;
        }
    }

    if let Some(file_name) = components.last() {
        if is_sensitive_filename(file_name) {
            return true;
        }
    }

    false
}

fn is_sensitive_filename(lower_name: &str) -> bool {
    if matches!(
        lower_name,
        ".env"
            | "credentials.json"
            | "service-account.json"
            | "secrets.json"
            | "secrets.yaml"
            | "secrets.yml"
            | ".npmrc"
            | ".netrc"
            | ".pypirc"
            | ".dockercfg"
    ) {
        return true;
    }

    if lower_name.starts_with(".env.")
        || lower_name.starts_with("id_rsa")
        || lower_name.starts_with("id_ed25519")
        || lower_name.starts_with("id_ecdsa")
        || lower_name.starts_with("id_dsa")
    {
        return true;
    }

    matches!(
        Path::new(lower_name).extension().and_then(|e| e.to_str()),
        Some("pem" | "key" | "p12" | "pfx" | "kdbx" | "jks")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn resolves_valid_paths_and_enforces_allowed_roots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root_a = dir.path().join("root-a");
        let root_b = dir.path().join("root-b");
        fs::create_dir_all(root_a.join("src")).expect("create src");
        fs::create_dir_all(&root_b).expect("create root_b");
        fs::write(root_a.join("src/lib.rs"), "pub fn ok() {}").expect("write lib.rs");

        let guard = PathGuard::new(vec![
            RootEntry {
                id: "a".to_owned(),
                path: root_a,
            },
            RootEntry {
                id: "b".to_owned(),
                path: root_b,
            },
        ])
        .expect("guard");

        let resolved = guard
            .resolve_path("a", "src/lib.rs", None)
            .expect("resolve src/lib.rs");
        assert!(resolved.ends_with(Path::new("src").join("lib.rs")));

        let allowed = vec!["a".to_owned()];
        let err = guard
            .resolve_path("b", ".", Some(&allowed))
            .expect_err("root b should be denied");
        assert!(matches!(err, PathGuardError::RootNotAllowed(_)));
    }

    #[test]
    fn blocks_traversal_and_absolute_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");

        for bad in ["../secret.txt", "a/../../b", "/etc/passwd", ""] {
            let err = guard
                .resolve_path("ws", bad, None)
                .expect_err("must reject traversal");
            assert!(
                matches!(err, PathGuardError::InvalidRelativePath(_)),
                "unexpected error for {bad}: {err:?}"
            );
        }
    }

    #[test]
    fn blocks_sensitive_files_case_insensitively() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join(".GIT")).expect("create .GIT");
        fs::create_dir_all(dir.path().join(".SSH")).expect("create .SSH");
        let sensitive_names = [
            ".env",
            ".ENV",
            ".Env.Local",
            "Server.PEM",
            "private.KEY",
            "ID_RSA",
            "id_ed25519.pub",
            "Credentials.JSON",
            ".GIT/CONFIG",
            ".SSH/known_hosts",
        ];

        for rel in sensitive_names {
            let full = dir.path().join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&full, "secret").expect("write dummy");
        }

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");

        for rel in sensitive_names {
            let err = guard
                .resolve_path("ws", rel, None)
                .expect_err("must block sensitive file");
            assert!(
                matches!(err, PathGuardError::SensitivePathBlocked(_)),
                "expected SensitivePathBlocked for {rel}, got {err:?}"
            );
        }
    }

    #[test]
    fn blocks_symlink_escape_when_supported() {
        let outer = tempfile::tempdir().expect("outer");
        let root = outer.path().join("root");
        let outside_file = outer.path().join("outside.txt");
        fs::create_dir_all(&root).expect("create root");
        fs::write(&outside_file, "outside").expect("write outside");

        let link_path = root.join("escape.txt");
        #[cfg(windows)]
        let link_res = std::os::windows::fs::symlink_file(&outside_file, &link_path);
        #[cfg(unix)]
        let link_res = std::os::unix::fs::symlink(&outside_file, &link_path);

        if link_res.is_err() {
            // Unprivileged Windows without Developer Mode cannot create symlinks.
            return;
        }

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: root,
        }])
        .expect("guard");

        let err = guard
            .resolve_path("ws", "escape.txt", None)
            .expect_err("symlink escape must be blocked");
        assert!(matches!(err, PathGuardError::SymlinkEscape(_)));
    }
}

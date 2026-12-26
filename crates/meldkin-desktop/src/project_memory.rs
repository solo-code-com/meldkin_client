//! Per-root manual Project Memory v1 storage, Git staleness check, and Markdown handoff.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::paths::AppPaths;
use crate::security::atomic_io::write_file_atomic;
use crate::security::redactor::SecretRedactor;
use crate::tools::ToolError;

/// Current JSON schema version for persisted Project Memory records.
pub const PROJECT_MEMORY_SCHEMA_VERSION: u32 = 1;

/// Per-field UTF-8 byte budgets for user-entered Project Memory fields.
pub const MAX_CURRENT_WORK_BYTES: usize = 1_500;
pub const MAX_NEXT_STEP_BYTES: usize = 1_000;
pub const MAX_DECISIONS_BYTES: usize = 2_000;
pub const MAX_VERIFICATION_BYTES: usize = 1_000;

/// Maximum UTF-8 byte size for the rendered Markdown handoff.
pub const MAX_EXPORT_BYTES: usize = 4_096;

const FIELD_TRUNCATION_SUFFIX: &str = "... [truncated]";
const EXPORT_TRUNCATION_NOTICE: &str = "\n\n...[truncated to fit 4096-byte handoff budget]";

/// Git repository inspection status for a root directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitStatusKind {
    Git,
    NonGit,
    Unavailable,
}

/// Snapshot of a root's Git branch and short commit SHA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStateSnapshot {
    pub status: GitStatusKind,
    pub branch: Option<String>,
    pub commit: Option<String>,
}

/// Persisted versioned JSON record for a single `(root_id, canonical_path)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMemoryRecord {
    pub schema: u32,
    pub root_id: String,
    pub canonical_path: String,
    pub current_work: String,
    pub next_step: String,
    pub decisions_constraints: String,
    pub verification: String,
    pub updated_at_ms: u64,
    pub branch: Option<String>,
    pub commit: Option<String>,
}

/// User-submitted payload for updating Project Memory.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProjectMemoryInput {
    #[serde(default)]
    pub current_work: String,
    #[serde(default)]
    pub next_step: String,
    #[serde(default)]
    pub decisions_constraints: String,
    #[serde(default)]
    pub verification: String,
}

/// API response view combining persisted record, live Git staleness, and Markdown handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectMemoryView {
    pub root_id: String,
    pub exists: bool,
    pub corrupt_recovered: bool,
    pub record: ProjectMemoryRecord,
    pub current_git: GitStateSnapshot,
    pub stale: bool,
    pub stale_reason: Option<String>,
    pub markdown: String,
    pub truncated: bool,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn cap_utf8_with_suffix(input: &str, max_bytes: usize, suffix: &str) -> (String, bool) {
    let trimmed = input.trim();
    if trimmed.len() <= max_bytes {
        return (trimmed.to_owned(), false);
    }
    if max_bytes <= suffix.len() {
        let cut = floor_char_boundary(trimmed, max_bytes);
        return (trimmed[..cut].to_owned(), true);
    }
    let budget = max_bytes - suffix.len();
    let cut = floor_char_boundary(trimmed, budget);
    let mut out = String::with_capacity(cut + suffix.len());
    out.push_str(&trimmed[..cut]);
    out.push_str(suffix);
    (out, true)
}

fn sanitize_root_slug(root_id: &str) -> String {
    let mut slug = String::new();
    for ch in root_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else {
            slug.push('-');
        }
        if slug.len() >= 32 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "root".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Computes the isolated storage path in `DATA_DIR/project_memory/` bound to both `root_id` and `canonical_root`.
pub fn memory_file_path(paths: &AppPaths, root_id: &str, canonical_root: &Path) -> PathBuf {
    let canonical_str = canonical_root.to_string_lossy();
    let mut hasher = Sha256::new();
    hasher.update(root_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(canonical_str.as_bytes());
    let digest = hasher.finalize();
    let mut hex_prefix = String::with_capacity(24);
    for b in &digest[..12] {
        let _ = write!(&mut hex_prefix, "{b:02x}");
    }
    let slug = sanitize_root_slug(root_id);
    paths
        .project_memory_dir()
        .join(format!("{slug}-{hex_prefix}.json"))
}

fn empty_record(root_id: &str, canonical_root: &Path) -> ProjectMemoryRecord {
    ProjectMemoryRecord {
        schema: PROJECT_MEMORY_SCHEMA_VERSION,
        root_id: root_id.to_owned(),
        canonical_path: canonical_root.to_string_lossy().into_owned(),
        current_work: String::new(),
        next_step: String::new(),
        decisions_constraints: String::new(),
        verification: String::new(),
        updated_at_ms: 0,
        branch: None,
        commit: None,
    }
}

/// Probes Git branch and short commit SHA without invoking external processes.
pub fn probe_git_state(root_path: &Path) -> GitStateSnapshot {
    let dot_git = root_path.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let Ok(raw) = fs::read_to_string(&dot_git) else {
            return GitStateSnapshot {
                status: GitStatusKind::Unavailable,
                branch: None,
                commit: None,
            };
        };
        let Some(target) = raw.trim().strip_prefix("gitdir:") else {
            return GitStateSnapshot {
                status: GitStatusKind::Unavailable,
                branch: None,
                commit: None,
            };
        };
        let target_path = PathBuf::from(target.trim());
        if target_path.is_absolute() {
            target_path
        } else {
            root_path.join(target_path)
        }
    } else {
        return GitStateSnapshot {
            status: GitStatusKind::NonGit,
            branch: None,
            commit: None,
        };
    };

    if !git_dir.is_dir() {
        return GitStateSnapshot {
            status: GitStatusKind::Unavailable,
            branch: None,
            commit: None,
        };
    }

    let ref_dir = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(common) if !common.trim().is_empty() => {
            let p = PathBuf::from(common.trim());
            if p.is_absolute() {
                p
            } else {
                git_dir.join(p)
            }
        }
        _ => git_dir.clone(),
    };

    let Ok(head_raw) = fs::read_to_string(git_dir.join("HEAD")) else {
        return GitStateSnapshot {
            status: GitStatusKind::Unavailable,
            branch: None,
            commit: None,
        };
    };
    let head = head_raw.trim();
    if head.is_empty() {
        return GitStateSnapshot {
            status: GitStatusKind::Unavailable,
            branch: None,
            commit: None,
        };
    }

    if let Some(ref_name) = head.strip_prefix("ref:") {
        let ref_rel = ref_name.trim();
        let branch = if let Some(b) = ref_rel.strip_prefix("refs/heads/") {
            Some(b.to_owned())
        } else {
            ref_rel.rsplit('/').next().map(ToOwned::to_owned)
        };
        let commit = read_git_ref_short(&ref_dir, ref_rel);
        return GitStateSnapshot {
            status: GitStatusKind::Git,
            branch,
            commit,
        };
    }

    let short = short_sha(head);
    if short.is_none() {
        return GitStateSnapshot {
            status: GitStatusKind::Unavailable,
            branch: None,
            commit: None,
        };
    }

    GitStateSnapshot {
        status: GitStatusKind::Git,
        branch: None,
        commit: short,
    }
}

fn short_sha(raw: &str) -> Option<String> {
    let hex: String = raw
        .trim()
        .chars()
        .take(7)
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex.len() >= 7 {
        Some(hex)
    } else {
        None
    }
}

fn read_git_ref_short(ref_dir: &Path, ref_rel: &str) -> Option<String> {
    let mut candidate = ref_dir.to_path_buf();
    for part in ref_rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        candidate.push(part);
    }
    if let Ok(loose) = fs::read_to_string(&candidate) {
        if let Some(sha) = short_sha(&loose) {
            return Some(sha);
        }
    }
    let packed = fs::read_to_string(ref_dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
            continue;
        }
        if let Some((sha, name)) = trimmed.split_once(' ') {
            if name.trim() == ref_rel {
                return short_sha(sha);
            }
        }
    }
    None
}

fn compute_staleness(
    record: &ProjectMemoryRecord,
    current: &GitStateSnapshot,
) -> (bool, Option<String>) {
    if current.status != GitStatusKind::Git {
        return (false, None);
    }
    let branch_diff = current.branch != record.branch;
    let commit_diff = current.commit != record.commit;

    match (branch_diff, commit_diff) {
        (true, true) => (
            true,
            Some(format!(
                "branch changed ({} -> {}) and commit changed ({} -> {})",
                record.branch.as_deref().unwrap_or("detached"),
                current.branch.as_deref().unwrap_or("detached"),
                record.commit.as_deref().unwrap_or("unborn"),
                current.commit.as_deref().unwrap_or("unborn"),
            )),
        ),
        (true, false) => (
            true,
            Some(format!(
                "branch changed ({} -> {})",
                record.branch.as_deref().unwrap_or("detached"),
                current.branch.as_deref().unwrap_or("detached"),
            )),
        ),
        (false, true) => (
            true,
            Some(format!(
                "commit changed ({} -> {})",
                record.commit.as_deref().unwrap_or("unborn"),
                current.commit.as_deref().unwrap_or("unborn"),
            )),
        ),
        (false, false) => (false, None),
    }
}

fn render_markdown_handoff(
    record: &ProjectMemoryRecord,
    current_git: &GitStateSnapshot,
    stale_reason: Option<&str>,
    field_truncated: bool,
) -> (String, bool) {
    let git_line = match current_git.status {
        GitStatusKind::Git => {
            let b = record.branch.as_deref().unwrap_or("detached");
            let c = record.commit.as_deref().unwrap_or("unborn");
            format!("`{b}` @ `{c}`")
        }
        GitStatusKind::NonGit => "Not a Git repository".to_owned(),
        GitStatusKind::Unavailable => "Git state unavailable".to_owned(),
    };

    let stale_line = stale_reason
        .map(|r| format!("- **Warning:** Workspace Git state changed since save ({r}).\n"))
        .unwrap_or_default();

    let updated = if record.updated_at_ms > 0 {
        format!("{} ms (Unix)", record.updated_at_ms)
    } else {
        "Not saved yet".to_owned()
    };

    let raw = format!(
        "# Project Memory Handoff ({})\n\n\
         - **Root:** `{}`\n\
         - **Updated:** {}\n\
         - **Git:** {}\n\
         {}\n\
         ## Current Work\n{}\n\n\
         ## Next Step\n{}\n\n\
         ## Decisions & Constraints\n{}\n\n\
         ## Verification\n{}\n",
        record.root_id,
        record.root_id,
        updated,
        git_line,
        stale_line,
        if record.current_work.is_empty() {
            "_None recorded._"
        } else {
            &record.current_work
        },
        if record.next_step.is_empty() {
            "_None recorded._"
        } else {
            &record.next_step
        },
        if record.decisions_constraints.is_empty() {
            "_None recorded._"
        } else {
            &record.decisions_constraints
        },
        if record.verification.is_empty() {
            "_None recorded._"
        } else {
            &record.verification
        },
    );

    let redacted = SecretRedactor::redact(&raw);
    if redacted.len() <= MAX_EXPORT_BYTES {
        return (redacted.into_owned(), field_truncated);
    }
    let (capped, _) = cap_utf8_with_suffix(&redacted, MAX_EXPORT_BYTES, EXPORT_TRUNCATION_NOTICE);
    (capped, true)
}

/// Loads Project Memory for an already-authorized `(root_id, canonical_root)`.
pub fn load_project_memory(
    paths: &AppPaths,
    root_id: &str,
    canonical_root: &Path,
) -> ProjectMemoryView {
    let file_path = memory_file_path(paths, root_id, canonical_root);
    let current_git = probe_git_state(canonical_root);
    let canonical_str = canonical_root.to_string_lossy();

    let (exists, corrupt_recovered, record) = match fs::read_to_string(&file_path) {
        Ok(raw) => match serde_json::from_str::<ProjectMemoryRecord>(&raw) {
            Ok(rec)
                if rec.schema == PROJECT_MEMORY_SCHEMA_VERSION
                    && rec.root_id == root_id
                    && rec.canonical_path == canonical_str.as_ref() =>
            {
                (true, false, rec)
            }
            _ => (false, true, empty_record(root_id, canonical_root)),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            (false, false, empty_record(root_id, canonical_root))
        }
        Err(_) => (false, true, empty_record(root_id, canonical_root)),
    };

    let (stale, stale_reason) = if exists {
        compute_staleness(&record, &current_git)
    } else {
        (false, None)
    };
    let (markdown, truncated) =
        render_markdown_handoff(&record, &current_git, stale_reason.as_deref(), false);

    ProjectMemoryView {
        root_id: root_id.to_owned(),
        exists,
        corrupt_recovered,
        record,
        current_git,
        stale,
        stale_reason,
        markdown,
        truncated,
    }
}

/// Saves Project Memory atomically in `DATA_DIR/project_memory/` for `(root_id, canonical_root)`.
pub fn save_project_memory(
    paths: &AppPaths,
    root_id: &str,
    canonical_root: &Path,
    input: ProjectMemoryInput,
) -> Result<ProjectMemoryView, ToolError> {
    fs::create_dir_all(paths.project_memory_dir())?;

    let redacted_work = SecretRedactor::redact(&input.current_work);
    let redacted_next = SecretRedactor::redact(&input.next_step);
    let redacted_decisions = SecretRedactor::redact(&input.decisions_constraints);
    let redacted_verification = SecretRedactor::redact(&input.verification);

    let (current_work, t1) = cap_utf8_with_suffix(
        &redacted_work,
        MAX_CURRENT_WORK_BYTES,
        FIELD_TRUNCATION_SUFFIX,
    );
    let (next_step, t2) =
        cap_utf8_with_suffix(&redacted_next, MAX_NEXT_STEP_BYTES, FIELD_TRUNCATION_SUFFIX);
    let (decisions_constraints, t3) = cap_utf8_with_suffix(
        &redacted_decisions,
        MAX_DECISIONS_BYTES,
        FIELD_TRUNCATION_SUFFIX,
    );
    let (verification, t4) = cap_utf8_with_suffix(
        &redacted_verification,
        MAX_VERIFICATION_BYTES,
        FIELD_TRUNCATION_SUFFIX,
    );
    let field_truncated = t1 || t2 || t3 || t4;

    let current_git = probe_git_state(canonical_root);
    let record = ProjectMemoryRecord {
        schema: PROJECT_MEMORY_SCHEMA_VERSION,
        root_id: root_id.to_owned(),
        canonical_path: canonical_root.to_string_lossy().into_owned(),
        current_work,
        next_step,
        decisions_constraints,
        verification,
        updated_at_ms: now_unix_ms(),
        branch: current_git.branch.clone(),
        commit: current_git.commit.clone(),
    };

    let file_path = memory_file_path(paths, root_id, canonical_root);
    let json = serde_json::to_string_pretty(&record).map_err(|err| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to serialize project memory: {err}"
        )))
    })?;
    write_file_atomic(&file_path, json.as_bytes())?;

    let (markdown, truncated) =
        render_markdown_handoff(&record, &current_git, None, field_truncated);

    Ok(ProjectMemoryView {
        root_id: root_id.to_owned(),
        exists: true,
        corrupt_recovered: false,
        record,
        current_git,
        stale: false,
        stale_reason: None,
        markdown,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn save_and_reload_isolates_roots_and_root_id_reuse() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let root_a = tmp.path().join("repo-a");
        let root_b = tmp.path().join("repo-b");
        let root_c = tmp.path().join("repo-c");
        fs::create_dir_all(&root_a).expect("root_a");
        fs::create_dir_all(&root_b).expect("root_b");
        fs::create_dir_all(&root_c).expect("root_c");
        let canon_a = fs::canonicalize(&root_a).expect("canon_a");
        let canon_b = fs::canonicalize(&root_b).expect("canon_b");
        let canon_c = fs::canonicalize(&root_c).expect("canon_c");

        let saved_a = save_project_memory(
            &paths,
            "proj",
            &canon_a,
            ProjectMemoryInput {
                current_work: "Implement OAuth".to_owned(),
                next_step: "Add unit tests".to_owned(),
                decisions_constraints: "Use PKCE S256".to_owned(),
                verification: "cargo test".to_owned(),
            },
        )
        .expect("save a");
        assert!(saved_a.exists);
        assert_eq!(saved_a.current_git.status, GitStatusKind::NonGit);

        // Reload same (root_id, canonical_path) returns saved data.
        let loaded_a = load_project_memory(&paths, "proj", &canon_a);
        assert!(loaded_a.exists);
        assert_eq!(loaded_a.record.current_work, "Implement OAuth");

        // Different root ID does not see proj's memory.
        let loaded_b = load_project_memory(&paths, "other", &canon_b);
        assert!(!loaded_b.exists);
        assert!(loaded_b.record.current_work.is_empty());

        // Reusing the SAME root_id ("proj") for a DIFFERENT canonical path must not show old memory.
        let reused = load_project_memory(&paths, "proj", &canon_c);
        assert!(!reused.exists);
        assert!(reused.record.current_work.is_empty());
    }

    #[test]
    fn detects_branch_and_commit_staleness_on_real_git_repo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let repo = tmp.path().join("git-repo");
        fs::create_dir_all(&repo).expect("repo");

        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .expect("git cmd");
            assert!(status.success(), "git {args:?} failed");
        };

        run_git(&["init"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Tester"]);
        fs::write(repo.join("README.md"), "v1\n").expect("write");
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "initial"]);

        let canon = fs::canonicalize(&repo).expect("canon");
        let saved = save_project_memory(
            &paths,
            "ws",
            &canon,
            ProjectMemoryInput {
                current_work: "On initial commit".to_owned(),
                ..Default::default()
            },
        )
        .expect("save");
        assert_eq!(saved.current_git.status, GitStatusKind::Git);
        assert!(!saved.stale);

        // New commit on same branch -> commit staleness.
        fs::write(repo.join("README.md"), "v2\n").expect("write v2");
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "second"]);

        let after_commit = load_project_memory(&paths, "ws", &canon);
        assert!(after_commit.stale);
        assert!(after_commit
            .stale_reason
            .as_deref()
            .unwrap_or("")
            .contains("commit changed"));

        // Switch branch -> branch + commit staleness.
        run_git(&["checkout", "-b", "feature/memory"]);
        let after_branch = load_project_memory(&paths, "ws", &canon);
        assert!(after_branch.stale);
        assert!(after_branch
            .stale_reason
            .as_deref()
            .unwrap_or("")
            .contains("branch changed"));
    }

    #[test]
    fn corrupt_json_recovers_gracefully() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let root = tmp.path().join("ws");
        fs::create_dir_all(&root).expect("root");
        let canon = fs::canonicalize(&root).expect("canon");

        fs::create_dir_all(paths.project_memory_dir()).expect("dir");
        let file = memory_file_path(&paths, "ws", &canon);
        fs::write(&file, "{broken json!!!").expect("corrupt write");

        let loaded = load_project_memory(&paths, "ws", &canon);
        assert!(!loaded.exists);
        assert!(loaded.corrupt_recovered);
        assert!(loaded.record.current_work.is_empty());
    }

    #[test]
    fn truncates_vietnamese_utf8_safely_and_redacts_secrets() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let root = tmp.path().join("ws");
        fs::create_dir_all(&root).expect("root");
        let canon = fs::canonicalize(&root).expect("canon");

        let long_vn = "Tiếng Việt có dấu rất dài 🚀 ".repeat(200);
        let fake_aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let saved = save_project_memory(
            &paths,
            "ws",
            &canon,
            ProjectMemoryInput {
                current_work: long_vn.clone(),
                next_step: long_vn.clone(),
                decisions_constraints: format!("Avoid leaking {fake_aws} and {long_vn}"),
                verification: long_vn,
            },
        )
        .expect("save");

        assert!(saved.truncated);
        assert!(saved.markdown.len() <= MAX_EXPORT_BYTES);
        assert!(saved.markdown.contains("[REDACTED]"));
        assert!(!saved.markdown.contains(fake_aws));
    }

    #[test]
    fn detects_staleness_from_detached_head_to_branch_and_unborn_to_first_commit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let repo = tmp.path().join("git-edge");
        fs::create_dir_all(&repo).expect("repo");

        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .expect("git cmd");
            assert!(status.success(), "git {args:?} failed");
        };

        // 1. Unborn repo (no commits yet) -> first commit must be detected as stale.
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Tester"]);

        let canon = fs::canonicalize(&repo).expect("canon");
        let saved_unborn = save_project_memory(
            &paths,
            "ws",
            &canon,
            ProjectMemoryInput {
                current_work: "Before first commit".to_owned(),
                ..Default::default()
            },
        )
        .expect("save unborn");
        assert_eq!(saved_unborn.record.branch.as_deref(), Some("main"));
        assert_eq!(saved_unborn.record.commit, None);

        fs::write(repo.join("README.md"), "hello\n").expect("write");
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "first"]);

        let after_first_commit = load_project_memory(&paths, "ws", &canon);
        assert!(after_first_commit.stale);
        assert!(after_first_commit
            .stale_reason
            .as_deref()
            .unwrap_or("")
            .contains("commit changed"));

        // 2. Detached HEAD -> switching to branch at the SAME commit must be detected as stale.
        run_git(&["checkout", "--detach", "HEAD"]);
        let saved_detached = save_project_memory(
            &paths,
            "ws",
            &canon,
            ProjectMemoryInput {
                current_work: "On detached HEAD".to_owned(),
                ..Default::default()
            },
        )
        .expect("save detached");
        assert_eq!(saved_detached.record.branch, None);
        assert!(saved_detached.record.commit.is_some());

        run_git(&["checkout", "main"]);
        let after_reattach = load_project_memory(&paths, "ws", &canon);
        assert!(after_reattach.stale);
        assert!(after_reattach
            .stale_reason
            .as_deref()
            .unwrap_or("")
            .contains("branch changed"));
    }

    #[test]
    fn redacts_secret_straddling_field_and_export_length_limits() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let root = tmp.path().join("ws");
        fs::create_dir_all(&root).expect("root");
        let canon = fs::canonicalize(&root).expect("canon");

        // Place a fake AWS key straddling MAX_CURRENT_WORK_BYTES (1500) so half would remain if truncated first.
        let fake_aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let prefix = "x".repeat(MAX_CURRENT_WORK_BYTES - FIELD_TRUNCATION_SUFFIX.len() - 7);
        let straddling_work = format!("{prefix} {fake_aws} trailing");

        let saved = save_project_memory(
            &paths,
            "ws",
            &canon,
            ProjectMemoryInput {
                current_work: straddling_work,
                next_step: format!("{} {}", "y".repeat(MAX_NEXT_STEP_BYTES - 20), fake_aws),
                decisions_constraints: "z".repeat(MAX_DECISIONS_BYTES),
                verification: "v".repeat(MAX_VERIFICATION_BYTES),
            },
        )
        .expect("save");

        assert!(saved.truncated);
        assert!(saved.markdown.len() <= MAX_EXPORT_BYTES);
        assert!(!saved.record.current_work.contains("AKIA"));
        assert!(!saved.markdown.contains("AKIA"));
        assert!(!saved.markdown.contains("IOSFODNN7EXAMPLE"));
    }
}

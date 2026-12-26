//! Safe read-only `git_audit` tool with flag-injection protection.

use std::path::Path;
use std::process::Stdio;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::security::path_guard::{is_sensitive_relative_path, PathGuard};
use crate::tools::ToolError;

const DEFAULT_LOG_LIMIT: u32 = 20;
const MAX_LOG_LIMIT: u32 = 100;
const MAX_GIT_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 16 * 1024;

const SENSITIVE_DIFF_EXCLUDES: &[&str] = &[
    ":(glob,exclude)**/.env",
    ":(glob,exclude)**/.env.*",
    ":(glob,exclude)**/*.pem",
    ":(glob,exclude)**/*.key",
    ":(glob,exclude)**/id_rsa*",
    ":(glob,exclude)**/id_ed25519*",
    ":(glob,exclude)**/id_ecdsa*",
    ":(glob,exclude)**/id_dsa*",
    ":(glob,exclude)**/credentials.json",
    ":(glob,exclude)**/secrets.*",
    ":(glob,exclude)**/*.p12",
    ":(glob,exclude)**/*.pfx",
    ":(glob,exclude)**/.npmrc",
    ":(glob,exclude)**/.netrc",
    ":(glob,exclude)**/.pypirc",
    ":(glob,exclude)**/.ssh/**",
];

/// Whitelisted read-only git inspection modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitAuditMode {
    Status,
    Log,
    Diff,
    DiffStat,
}

impl GitAuditMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Log => "log",
            Self::Diff => "diff",
            Self::DiffStat => "diff_stat",
        }
    }
}

/// Builds safe, flag-injection-resistant `git` CLI arguments.
pub fn build_git_args(
    mode: GitAuditMode,
    limit: Option<u32>,
    target: Option<&str>,
) -> Result<Vec<String>, ToolError> {
    build_git_args_with_excludes(mode, limit, target, &[])
}

fn build_git_args_with_excludes(
    mode: GitAuditMode,
    limit: Option<u32>,
    target: Option<&str>,
    extra_excludes: &[String],
) -> Result<Vec<String>, ToolError> {
    let mut args = vec![
        "-c".to_owned(),
        "core.fsmonitor=false".to_owned(),
        "-c".to_owned(),
        "core.quotepath=false".to_owned(),
        "-c".to_owned(),
        "core.pager=cat".to_owned(),
        "--no-pager".to_owned(),
    ];

    match mode {
        GitAuditMode::Status => {
            args.push("status".to_owned());
            args.push("--porcelain=v1".to_owned());
            args.push("-b".to_owned());
        }
        GitAuditMode::Log => {
            let n = limit.unwrap_or(DEFAULT_LOG_LIMIT).clamp(1, MAX_LOG_LIMIT);
            args.push("log".to_owned());
            args.push("--oneline".to_owned());
            args.push("-n".to_owned());
            args.push(n.to_string());
        }
        GitAuditMode::Diff => {
            args.push("diff".to_owned());
            args.push("--no-ext-diff".to_owned());
            args.push("--no-textconv".to_owned());
        }
        GitAuditMode::DiffStat => {
            args.push("diff".to_owned());
            args.push("--no-ext-diff".to_owned());
            args.push("--no-textconv".to_owned());
            args.push("--stat".to_owned());
        }
    }

    let trimmed_target = target.map(str::trim).filter(|s| !s.is_empty());
    if let Some(trimmed) = trimmed_target {
        if trimmed.starts_with('-') || trimmed.contains('\0') {
            return Err(ToolError::InvalidParams(
                "git target must not start with '-' or contain null bytes".to_owned(),
            ));
        }
        if is_sensitive_relative_path(Path::new(trimmed)) {
            return Err(ToolError::InvalidParams(format!(
                "git target '{trimmed}' refers to a sensitive path"
            )));
        }
        args.push("--".to_owned());
        args.push(trimmed.to_owned());
        if matches!(mode, GitAuditMode::Diff | GitAuditMode::DiffStat) {
            for pat in SENSITIVE_DIFF_EXCLUDES {
                args.push((*pat).to_owned());
            }
            for rel in extra_excludes {
                args.push(format!(":(exclude){rel}"));
            }
        }
    } else if matches!(mode, GitAuditMode::Diff | GitAuditMode::DiffStat) {
        args.push("--".to_owned());
        args.push(".".to_owned());
        for pat in SENSITIVE_DIFF_EXCLUDES {
            args.push((*pat).to_owned());
        }
        for rel in extra_excludes {
            args.push(format!(":(exclude){rel}"));
        }
    } else if matches!(mode, GitAuditMode::Status) && !extra_excludes.is_empty() {
        args.push("--".to_owned());
        args.push(".".to_owned());
        for rel in extra_excludes {
            args.push(format!(":(exclude){rel}"));
        }
    }

    Ok(args)
}

/// Executes `git_audit` in the resolved workspace root with bounded stdout/stderr capture.
pub async fn git_audit(
    guard: &PathGuard,
    root: &str,
    mode: GitAuditMode,
    limit: Option<u32>,
    target: Option<&str>,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    let root_entry = guard.resolve_root(root, allowed_roots)?;
    if let Some(trimmed) = target.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = root_entry.path.join(trimmed);
        if guard.is_protected_path(&candidate)
            || Path::new(trimmed).components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            })
        {
            return Err(ToolError::InvalidParams(format!(
                "git target '{trimmed}' is outside allowed root or protected"
            )));
        }
    }
    let extra_excludes = guard.protected_relative_paths_under(&root_entry.path);
    let args = build_git_args_with_excludes(mode, limit, target, &extra_excludes)?;

    let mut child = Command::new("git")
        .args(&args)
        .current_dir(&root_entry.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| ToolError::CommandFailed("missing git stdout pipe".to_owned()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| ToolError::CommandFailed("missing git stderr pipe".to_owned()))?;

    let (out_res, err_res, status_res) = tokio::join!(
        read_bounded_pipe(stdout_pipe, MAX_GIT_OUTPUT_BYTES),
        read_bounded_pipe(stderr_pipe, MAX_GIT_STDERR_BYTES),
        child.wait(),
    );
    let (stdout_buf, truncated) = out_res?;
    let (stderr_buf, _) = err_res?;
    let status = status_res?;

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_buf).trim().to_owned();
        return Err(ToolError::CommandFailed(format!(
            "git {} failed: {}",
            mode.as_str(),
            stderr
        )));
    }

    let mut stdout = String::from_utf8_lossy(&stdout_buf).into_owned();
    if truncated {
        stdout.push_str("\n... [TRUNCATED: git output exceeded 256 KB limit]");
    }
    Ok(json!({
        "root": root,
        "mode": mode.as_str(),
        "output": stdout,
    }))
}

/// Drains `reader` completely to prevent child pipe deadlocks while retaining at most `cap` bytes.
async fn read_bounded_pipe<R>(mut reader: R, cap: usize) -> std::io::Result<(Vec<u8>, bool)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut chunk = [0_u8; 8192];

    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if kept.len() < cap {
            let remaining = cap - kept.len();
            let take = remaining.min(n);
            kept.extend_from_slice(&chunk[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    Ok((kept, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::path_guard::RootEntry;
    use std::fs;
    use std::process::Command as StdCommand;

    #[test]
    fn build_git_args_includes_safety_flags_and_separator() {
        let status =
            build_git_args(GitAuditMode::Status, None, Some("src/main.rs")).expect("status args");
        assert!(status.starts_with(&[
            "-c".to_owned(),
            "core.fsmonitor=false".to_owned(),
            "-c".to_owned(),
            "core.quotepath=false".to_owned(),
            "-c".to_owned(),
            "core.pager=cat".to_owned(),
            "--no-pager".to_owned(),
        ]));
        assert!(status.ends_with(&["--".to_owned(), "src/main.rs".to_owned()]));

        let diff = build_git_args(GitAuditMode::Diff, None, None).expect("diff args");
        assert!(diff.contains(&"--no-ext-diff".to_owned()));
        assert!(diff.contains(&"--no-textconv".to_owned()));
        assert!(diff.contains(&":(glob,exclude)**/.env".to_owned()));

        let targeted_diff =
            build_git_args(GitAuditMode::Diff, None, Some("src")).expect("targeted diff");
        assert!(targeted_diff.contains(&"src".to_owned()));
        assert!(targeted_diff.contains(&":(glob,exclude)**/.env".to_owned()));

        let diff_stat = build_git_args(GitAuditMode::DiffStat, None, None).expect("diff_stat args");
        assert!(diff_stat.contains(&"--stat".to_owned()));

        let log = build_git_args(GitAuditMode::Log, Some(5), None).expect("log args");
        assert!(log.windows(2).any(|w| w == ["-n", "5"]));
    }

    #[test]
    fn build_git_args_rejects_flag_injection() {
        for bad in ["-e", "--exec=calc", "--output=/tmp/pwn", " -u"] {
            let err = build_git_args(GitAuditMode::Diff, None, Some(bad))
                .expect_err("must reject leading dash");
            assert!(matches!(err, ToolError::InvalidParams(_)));
        }
    }

    #[tokio::test]
    async fn git_audit_runs_against_real_temp_repo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_git = |args: &[&str]| {
            let out = StdCommand::new("git")
                .args(args)
                .current_dir(dir.path())
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run_git(&["init"]);
        run_git(&["config", "user.email", "test@meldkin.local"]);
        run_git(&["config", "user.name", "Meldkin Test"]);
        fs::write(dir.path().join("README.md"), "hello\n").expect("write readme");
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "initial commit"]);

        fs::write(dir.path().join("README.md"), "hello\nworld\n").expect("modify readme");

        let guard = PathGuard::new(vec![RootEntry {
            id: "repo".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");

        let status = git_audit(&guard, "repo", GitAuditMode::Status, None, None, None)
            .await
            .expect("git status");
        assert!(status["output"]
            .as_str()
            .expect("output")
            .contains("README.md"));

        let log = git_audit(&guard, "repo", GitAuditMode::Log, Some(5), None, None)
            .await
            .expect("git log");
        assert!(log["output"]
            .as_str()
            .expect("output")
            .contains("initial commit"));

        let diff = git_audit(
            &guard,
            "repo",
            GitAuditMode::Diff,
            None,
            Some("README.md"),
            None,
        )
        .await
        .expect("git diff");
        assert!(diff["output"].as_str().expect("output").contains("+world"));

        let diff_stat = git_audit(&guard, "repo", GitAuditMode::DiffStat, None, None, None)
            .await
            .expect("git diff_stat");
        assert!(diff_stat["output"]
            .as_str()
            .expect("output")
            .contains("README.md"));

        // Write a >300 KB tracked modification to confirm bounded pipe drains without deadlock.
        let large_body = "line_of_data_0123456789abcdef\n".repeat(12_000);
        fs::write(dir.path().join("README.md"), large_body).expect("write large README");
        let large_diff = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            git_audit(&guard, "repo", GitAuditMode::Diff, None, None, None),
        )
        .await
        .expect("must not deadlock on large diff")
        .expect("large diff ok");
        let out_str = large_diff["output"].as_str().expect("output");
        assert!(out_str.contains("TRUNCATED: git output exceeded 256 KB limit"));
    }

    #[tokio::test]
    async fn git_audit_excludes_secrets_when_directory_target_is_provided() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).expect("src_dir");
        fs::write(src_dir.join("app.rs"), "fn main() {}\n").expect("app.rs");
        fs::write(src_dir.join(".env"), "DB_PASS=old_secret\n").expect("env");
        fs::write(src_dir.join("private.pem"), "PEM_OLD\n").expect("pem");

        for args in [
            vec!["init"],
            vec!["config", "user.name", "Meldkin"],
            vec!["config", "user.email", "test@meldkin.dev"],
            vec!["add", "."],
            vec!["commit", "-m", "initial"],
        ] {
            let status = StdCommand::new("git")
                .args(args)
                .current_dir(dir.path())
                .status()
                .expect("git init");
            assert!(status.success());
        }

        fs::write(src_dir.join("app.rs"), "fn main() { println!(\"ok\"); }\n").expect("edit app");
        fs::write(src_dir.join(".env"), "DB_PASS=new_leaked_secret\n").expect("edit env");
        fs::write(src_dir.join("private.pem"), "PEM_NEW_LEAK\n").expect("edit pem");

        let guard = PathGuard::new(vec![RootEntry {
            id: "repo".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");

        let diff = git_audit(&guard, "repo", GitAuditMode::Diff, None, Some("src"), None)
            .await
            .expect("diff src");
        let out = diff["output"].as_str().expect("output");
        assert!(out.contains("src/app.rs"));
        assert!(!out.contains("new_leaked_secret"));
        assert!(!out.contains("PEM_NEW_LEAK"));
    }
}

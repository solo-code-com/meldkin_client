//! Isolated `submit_task_spec` tool writing markdown specs into `DATA_DIR/inbox/`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use meldkin_protocol::envelope::SCOPE_INBOX;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::paths::AppPaths;
use crate::security::atomic_io::write_file_atomic;
use crate::security::path_guard::PathGuard;
use crate::tools::ToolError;

/// Maximum number of `pending` items allowed in `DATA_DIR/inbox/`.
pub const INBOX_MAX_PENDING: usize = 100;
const DEDUPE_WINDOW_MS: u128 = 60_000;
const DEDUPE_DICE_THRESHOLD: f64 = 0.85;

/// Lifecycle status of an inbox markdown item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum InboxItemStatus {
    #[default]
    Pending,
    Done,
}

/// Persistent status map stored in `DATA_DIR/inbox_state.json`.
pub type InboxStateMap = BTreeMap<String, InboxItemStatus>;

pub fn scope_allows(granted_scope: &str, required: &str) -> bool {
    granted_scope
        .split_whitespace()
        .any(|token| token == required)
}

/// Validates that an inbox filename is a plain `.md` file without path separators or `..`.
pub fn is_valid_inbox_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name.ends_with(".md")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

/// Loads `DATA_DIR/inbox_state.json`, returning an empty map if absent or unreadable.
pub fn load_inbox_state(paths: &AppPaths) -> InboxStateMap {
    let Ok(raw) = fs::read_to_string(paths.inbox_state_path()) else {
        return InboxStateMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Atomically persists `DATA_DIR/inbox_state.json`.
pub fn save_inbox_state(paths: &AppPaths, state: &InboxStateMap) -> Result<(), ToolError> {
    let json = serde_json::to_string_pretty(state).map_err(|err| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to serialize inbox state: {err}"
        )))
    })?;
    write_file_atomic(&paths.inbox_state_path(), json.as_bytes())?;
    Ok(())
}

/// Counts `.md` files in `inbox_dir` whose status is not `Done`.
pub fn count_pending_inbox_items(paths: &AppPaths, state: &InboxStateMap) -> usize {
    let Ok(entries) = fs::read_dir(paths.inbox_dir()) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            let Ok(ft) = entry.file_type() else {
                return false;
            };
            if ft.is_symlink() || !ft.is_file() {
                return false;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_valid_inbox_filename(&name) {
                return false;
            }
            state
                .get(&name)
                .copied()
                .unwrap_or(InboxItemStatus::Pending)
                != InboxItemStatus::Done
        })
        .count()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn title_words(value: &str) -> HashSet<String> {
    value
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn dice_coefficient(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let overlap = a.intersection(b).count();
    (2 * overlap) as f64 / (a.len() + b.len()) as f64
}

fn parse_inbox_timestamp_ms(filename: &str, path: &std::path::Path) -> Option<u128> {
    if let Some((prefix, _)) = filename.split_once('-') {
        if let Ok(ts) = prefix.parse::<u128>() {
            return Some(ts);
        }
    }
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis())
}

fn extract_title_and_body(markdown: &str) -> (String, String) {
    let title = markdown
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .strip_prefix("# ")
        .unwrap_or("")
        .trim()
        .to_owned();
    let body = markdown
        .split_once("\n---\n\n")
        .map(|(_, b)| b.trim().to_owned())
        .unwrap_or_else(|| markdown.trim().to_owned());
    (title, body)
}

fn find_recent_duplicate(
    paths: &AppPaths,
    state: &InboxStateMap,
    clean_title: &str,
    body_hash: &str,
    now_ms: u128,
) -> Option<String> {
    let Ok(entries) = fs::read_dir(paths.inbox_dir()) else {
        return None;
    };
    let incoming_words = title_words(clean_title);

    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_valid_inbox_filename(&name) {
            continue;
        }
        if state
            .get(&name)
            .copied()
            .unwrap_or(InboxItemStatus::Pending)
            == InboxItemStatus::Done
        {
            continue;
        }
        let Some(created_ms) = parse_inbox_timestamp_ms(&name, &entry.path()) else {
            continue;
        };
        if now_ms.saturating_sub(created_ms) > DEDUPE_WINDOW_MS {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let (existing_title, existing_body) = extract_title_and_body(&content);
        if sha256_hex(existing_body.as_bytes()) == body_hash {
            return Some(name);
        }
        if dice_coefficient(&incoming_words, &title_words(&existing_title)) >= DEDUPE_DICE_THRESHOLD
        {
            return Some(name);
        }
    }
    None
}

fn slugify_title(title: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 60 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "task".to_owned()
    } else {
        trimmed
    }
}

pub fn submit_task_spec(
    paths: &AppPaths,
    guard: Option<&PathGuard>,
    granted_scope: &str,
    title: &str,
    root: Option<&str>,
    body: &str,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    if !scope_allows(granted_scope, SCOPE_INBOX) {
        return Err(ToolError::ScopeDenied(format!(
            "missing required scope '{SCOPE_INBOX}'"
        )));
    }

    let clean_title = title.trim();
    if clean_title.is_empty() || clean_title.len() > 200 {
        return Err(ToolError::InvalidParams(
            "title must be between 1 and 200 characters".to_owned(),
        ));
    }
    if body.trim().is_empty() {
        return Err(ToolError::InvalidParams(
            "body must not be empty".to_owned(),
        ));
    }

    if let (Some(root_id), Some(path_guard)) = (root, guard) {
        path_guard.resolve_root(root_id, allowed_roots)?;
    }

    paths.ensure_dirs()?;

    let mut state = load_inbox_state(paths);
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let body_hash = sha256_hex(body.trim().as_bytes());

    if let Some(existing_file) =
        find_recent_duplicate(paths, &state, clean_title, &body_hash, ts_ms)
    {
        let existing_path = paths.inbox_dir().join(&existing_file);
        return Ok(json!({
            "status": "duplicate",
            "file": existing_file,
            "path": existing_path.to_string_lossy(),
        }));
    }

    if count_pending_inbox_items(paths, &state) >= INBOX_MAX_PENDING {
        return Err(ToolError::InvalidParams(format!(
            "inbox pending limit ({INBOX_MAX_PENDING}) reached; clear completed items first"
        )));
    }

    let slug = slugify_title(clean_title);
    let filename = format!("{ts_ms}-{slug}.md");
    let dest = paths.inbox_dir().join(&filename);

    let root_line = root
        .map(|r| format!("- **Target root:** `{r}`\n"))
        .unwrap_or_default();
    let markdown = format!(
        "# {clean_title}\n\n- **Submitted at (ms):** {ts_ms}\n{root_line}\n---\n\n{body}\n"
    );

    write_file_atomic(&dest, markdown.as_bytes())?;
    state.insert(filename.clone(), InboxItemStatus::Pending);
    save_inbox_state(paths, &state)?;

    Ok(json!({
        "status": "saved",
        "file": filename,
        "path": dest.to_string_lossy(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meldkin_protocol::envelope::SCOPE_READ;
    use std::fs;

    #[test]
    fn writes_sanitized_markdown_to_inbox() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(dir.path());

        let res = submit_task_spec(
            &paths,
            None,
            &format!("{SCOPE_READ} {SCOPE_INBOX}"),
            "../../Fix Auth & Login!",
            Some("repo-a"),
            "Implement PKCE S256 check.",
            None,
        )
        .expect("submit task spec");

        let file = res["file"].as_str().expect("file");
        assert!(file.ends_with("-fix-auth-login.md"));
        assert!(!file.contains(".."));
        assert!(!file.contains('/'));

        let saved_path = paths.inbox_dir().join(file);
        let content = fs::read_to_string(saved_path).expect("read saved");
        assert!(content.contains("# ../../Fix Auth & Login!"));
        assert!(content.contains("Implement PKCE S256 check."));
        let state = load_inbox_state(&paths);
        assert_eq!(state.get(file), Some(&InboxItemStatus::Pending));
    }

    #[test]
    fn rejects_without_inbox_scope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(dir.path());

        let err = submit_task_spec(
            &paths,
            None,
            SCOPE_READ,
            "Build feature",
            None,
            "Details here.",
            None,
        )
        .expect_err("must reject missing scope");
        assert!(matches!(err, ToolError::ScopeDenied(_)));
    }

    #[test]
    fn deduplicates_identical_body_and_similar_title_within_60s() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(dir.path());
        let scope = format!("{SCOPE_READ} {SCOPE_INBOX}");

        let first = submit_task_spec(
            &paths,
            None,
            &scope,
            "Implement rate limiter in relay hub",
            None,
            "Add token bucket per user.",
            None,
        )
        .expect("first submit");
        assert_eq!(first["status"], "saved");
        let first_file = first["file"].as_str().expect("file").to_owned();

        // Identical body with different title -> duplicate.
        let dup_body = submit_task_spec(
            &paths,
            None,
            &scope,
            "Completely different title",
            None,
            "Add token bucket per user.",
            None,
        )
        .expect("dup body");
        assert_eq!(dup_body["status"], "duplicate");
        assert_eq!(dup_body["file"], first_file);

        // Highly similar title with different body -> duplicate (Dice >= 0.85).
        let dup_title = submit_task_spec(
            &paths,
            None,
            &scope,
            "Implement rate limiter in relay hub!",
            None,
            "Different details.",
            None,
        )
        .expect("dup title");
        assert_eq!(dup_title["status"], "duplicate");
        assert_eq!(dup_title["file"], first_file);
    }

    #[test]
    fn enforces_pending_limit_and_ignores_done_items() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(dir.path());
        paths.ensure_dirs().expect("dirs");

        let mut state = InboxStateMap::new();
        for idx in 0..INBOX_MAX_PENDING {
            let name = format!("1000-{idx:03}.md");
            fs::write(paths.inbox_dir().join(&name), format!("# Task {idx}\n")).expect("write");
            state.insert(name, InboxItemStatus::Pending);
        }
        save_inbox_state(&paths, &state).expect("save state");

        let scope = format!("{SCOPE_READ} {SCOPE_INBOX}");
        let err = submit_task_spec(
            &paths,
            None,
            &scope,
            "One too many",
            None,
            "Should be blocked by pending cap.",
            None,
        )
        .expect_err("must reject when 100 pending");
        assert!(matches!(err, ToolError::InvalidParams(_)));

        // Mark one item done -> should allow submitting again.
        state.insert("1000-000.md".to_owned(), InboxItemStatus::Done);
        save_inbox_state(&paths, &state).expect("save state");

        let ok = submit_task_spec(
            &paths,
            None,
            &scope,
            "Allowed after mark done",
            None,
            "Now pending count is 99.",
            None,
        )
        .expect("allowed after done");
        assert_eq!(ok["status"], "saved");
    }
}

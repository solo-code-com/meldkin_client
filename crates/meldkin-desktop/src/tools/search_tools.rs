//! Code search and symbol extraction tools: `find_files`, `search_code`, `list_symbols`.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use grep_regex::RegexMatcherBuilder;
use grep_searcher::sinks::UTF8;
use grep_searcher::{BinaryDetection, SearcherBuilder};
use ignore::WalkBuilder;
use regex::Regex;
use serde_json::{json, Value};

use crate::security::path_guard::{is_sensitive_relative_path, PathGuard};
use crate::tools::ToolError;

const DEFAULT_MAX_RESULTS: usize = 100;
const HARD_MAX_RESULTS: usize = 500;

fn should_skip_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git" | "node_modules" | "target"
    )
}

/// Reads `[boundaries].dirs` from `.harness.lock` at `root_path` (unless `harness.mode == "root"`).
fn load_harness_ignored_prefixes(root_path: &Path) -> Vec<String> {
    let lock_path = root_path.join(".harness.lock");
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return Vec::new();
    };

    let mut section = String::new();
    let mut mode = String::new();
    let mut collecting_dirs = false;
    let mut dirs_buf = String::new();

    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            collecting_dirs = false;
            continue;
        }
        if collecting_dirs {
            dirs_buf.push(' ');
            dirs_buf.push_str(line);
            if line.contains(']') {
                collecting_dirs = false;
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if section == "harness" && key == "mode" {
                mode = val.trim_matches('"').trim().to_ascii_lowercase();
            } else if section == "boundaries" && key == "dirs" {
                dirs_buf.push_str(val);
                if !val.contains(']') {
                    collecting_dirs = true;
                }
            }
        }
    }

    if mode == "root" || dirs_buf.is_empty() {
        return Vec::new();
    }

    let mut prefixes = Vec::new();
    let mut in_quote = false;
    let mut current = String::new();
    for ch in dirs_buf.chars() {
        match ch {
            '"' => {
                if in_quote {
                    let norm = current.trim().replace('\\', "/");
                    let trimmed = norm.trim_matches('/');
                    if !trimmed.is_empty()
                        && trimmed != "."
                        && !trimmed.split('/').any(|seg| seg == "..")
                    {
                        prefixes.push(trimmed.to_owned());
                    }
                    current.clear();
                    in_quote = false;
                } else {
                    in_quote = true;
                }
            }
            c if in_quote => current.push(c),
            _ => {}
        }
    }
    prefixes.sort();
    prefixes.dedup();
    prefixes
}

fn is_harness_ignored(root_path: &Path, entry_path: &Path, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    let Ok(rel) = entry_path.strip_prefix(root_path) else {
        return false;
    };
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    let rel_trimmed = rel_posix.trim_matches('/');
    if rel_trimmed.is_empty() {
        return false;
    }
    prefixes
        .iter()
        .any(|prefix| rel_trimmed == prefix || rel_trimmed.starts_with(&format!("{prefix}/")))
}

fn normalize_rel(root_path: &Path, entry_path: &Path) -> Option<String> {
    let rel = entry_path.strip_prefix(root_path).ok()?;
    if is_sensitive_relative_path(rel) {
        return None;
    }
    Some(rel.to_string_lossy().replace('\\', "/"))
}

fn glob_matches(pattern: &str, candidate: &str) -> bool {
    if !pattern.contains('*') && !pattern.contains('?') {
        return candidate
            .to_ascii_lowercase()
            .contains(&pattern.to_ascii_lowercase());
    }

    let mut regex_str = String::from("(?i)^");
    for ch in pattern.chars() {
        match ch {
            '*' => regex_str.push_str(".*"),
            '?' => regex_str.push('.'),
            other => regex_str.push_str(&regex::escape(&other.to_string())),
        }
    }
    regex_str.push('$');

    Regex::new(&regex_str)
        .map(|re| re.is_match(candidate))
        .unwrap_or(false)
}

pub fn find_files(
    guard: &PathGuard,
    root: &str,
    pattern: &str,
    path: Option<&str>,
    max_results: Option<usize>,
    allowed_roots: Option<&[String]>,
    cancel: &AtomicBool,
) -> Result<Value, ToolError> {
    let rel_base = path.unwrap_or(".");
    let search_dir = guard.resolve_path(root, rel_base, allowed_roots)?;
    let root_entry = guard.resolve_root(root, allowed_roots)?;
    let cap = max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, HARD_MAX_RESULTS);

    let ignored_prefixes = load_harness_ignored_prefixes(&root_entry.path);
    let root_for_filter = root_entry.path.clone();

    let mut walker = WalkBuilder::new(&search_dir);
    walker
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(move |entry| {
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let name = entry.file_name().to_string_lossy();
                if should_skip_dir_name(&name) {
                    return false;
                }
            }
            !is_harness_ignored(&root_for_filter, entry.path(), &ignored_prefixes)
        });

    let mut matches = Vec::new();
    let mut truncated = false;

    for result in walker.build() {
        if cancel.load(Ordering::Relaxed) {
            return Err(ToolError::Cancelled);
        }
        let Ok(entry) = result else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let Some(rel_str) = normalize_rel(&root_entry.path, entry.path()) else {
            continue;
        };
        if guard.is_protected_path(entry.path()) {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy();
        if glob_matches(pattern, &rel_str) || glob_matches(pattern, &file_name) {
            if matches.len() >= cap {
                truncated = true;
                break;
            }
            matches.push(rel_str);
        }
    }

    Ok(json!({
        "root": root,
        "pattern": pattern,
        "matches": matches,
        "truncated": truncated,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn search_code(
    guard: &PathGuard,
    root: &str,
    query: &str,
    path: Option<&str>,
    is_regex: bool,
    case_sensitive: bool,
    max_results: Option<usize>,
    allowed_roots: Option<&[String]>,
    cancel: &AtomicBool,
) -> Result<Value, ToolError> {
    if query.is_empty() {
        return Err(ToolError::InvalidParams(
            "query must not be empty".to_owned(),
        ));
    }
    let rel_base = path.unwrap_or(".");
    let search_dir = guard.resolve_path(root, rel_base, allowed_roots)?;
    let root_entry = guard.resolve_root(root, allowed_roots)?;
    let cap = max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, HARD_MAX_RESULTS);

    let pattern = if is_regex {
        query.to_owned()
    } else {
        regex::escape(query)
    };
    let matcher = RegexMatcherBuilder::new()
        .case_insensitive(!case_sensitive)
        .build(&pattern)
        .map_err(|err| ToolError::InvalidParams(format!("invalid search pattern: {err}")))?;

    let mut searcher = SearcherBuilder::new()
        .binary_detection(BinaryDetection::quit(b'\x00'))
        .line_number(true)
        .build();

    let ignored_prefixes = load_harness_ignored_prefixes(&root_entry.path);
    let root_for_filter = root_entry.path.clone();

    let mut walker = WalkBuilder::new(&search_dir);
    walker
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(move |entry| {
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let name = entry.file_name().to_string_lossy();
                if should_skip_dir_name(&name) {
                    return false;
                }
            }
            !is_harness_ignored(&root_for_filter, entry.path(), &ignored_prefixes)
        });

    let mut matches = Vec::new();
    let mut truncated = false;

    for result in walker.build() {
        if cancel.load(Ordering::Relaxed) {
            return Err(ToolError::Cancelled);
        }
        let Ok(entry) = result else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let Some(rel_str) = normalize_rel(&root_entry.path, entry.path()) else {
            continue;
        };
        if guard.is_protected_path(entry.path()) {
            continue;
        }

        let _ = searcher.search_path(
            &matcher,
            entry.path(),
            UTF8(|line_num, line_text| {
                if cancel.load(Ordering::Relaxed) {
                    return Ok(false);
                }
                if matches.len() >= cap {
                    truncated = true;
                    return Ok(false);
                }
                matches.push(json!({
                    "path": rel_str,
                    "line": line_num,
                    "text": line_text.trim_end_matches(&['\r', '\n'][..]),
                }));
                Ok(true)
            }),
        );

        if cancel.load(Ordering::Relaxed) {
            return Err(ToolError::Cancelled);
        }
        if truncated {
            break;
        }
    }

    Ok(json!({
        "root": root,
        "query": query,
        "matches": matches,
        "truncated": truncated,
    }))
}

pub fn list_symbols(
    guard: &PathGuard,
    root: &str,
    path: &str,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    let resolved = guard.resolve_path(root, path, allowed_roots)?;
    let content = fs::read_to_string(&resolved)
        .map_err(|err| ToolError::InvalidParams(format!("unable to read UTF-8 source: {err}")))?;

    let ext = resolved
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let patterns: Vec<(&str, Regex)> = match ext.as_str() {
        "rs" => vec![
            (
                "function",
                Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
                    .expect("rs fn"),
            ),
            (
                "struct",
                Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)")
                    .expect("rs struct"),
            ),
            (
                "enum",
                Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)")
                    .expect("rs enum"),
            ),
            (
                "trait",
                Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)")
                    .expect("rs trait"),
            ),
        ],
        "ts" | "tsx" | "js" | "jsx" | "mjs" => vec![
            (
                "function",
                Regex::new(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)")
                    .expect("ts fn"),
            ),
            (
                "class",
                Regex::new(r"^\s*(?:export\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)")
                    .expect("ts class"),
            ),
            (
                "interface",
                Regex::new(r"^\s*(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)")
                    .expect("ts interface"),
            ),
        ],
        "py" => vec![
            (
                "function",
                Regex::new(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)").expect("py def"),
            ),
            (
                "class",
                Regex::new(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)").expect("py class"),
            ),
        ],
        "go" => vec![
            (
                "function",
                Regex::new(r"^func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)").expect("go func"),
            ),
            (
                "type",
                Regex::new(r"^type\s+([A-Za-z_][A-Za-z0-9_]*)").expect("go type"),
            ),
        ],
        _ => vec![(
            "symbol",
            Regex::new(r"^\s*(?:pub\s+)?(?:fn|def|function|class|struct|enum|type)\s+([A-Za-z_][A-Za-z0-9_]*)")
                .expect("generic"),
        )],
    };

    let mut symbols = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        for (kind, re) in &patterns {
            if let Some(caps) = re.captures(line) {
                if let Some(name) = caps.get(1) {
                    symbols.push(json!({
                        "name": name.as_str(),
                        "kind": kind,
                        "line": idx + 1,
                    }));
                }
                break;
            }
        }
    }

    Ok(json!({
        "root": root,
        "path": path,
        "symbols": symbols,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::path_guard::RootEntry;

    fn setup_repo() -> (tempfile::TempDir, PathGuard) {
        let dir = tempfile::tempdir().expect("tempdir");
        // `.gitignore` only takes effect inside a git repo or with git_ignore rules;
        // `ignore::WalkBuilder` requires `.git` directory or `.ignore` unless configured.
        // Creating an empty `.git` directory lets `ignore` treat it as a git root.
        fs::create_dir_all(dir.path().join(".git")).expect("create .git");
        fs::write(dir.path().join(".gitignore"), "ignored_dir/\n*.log\n").expect("gitignore");
        fs::create_dir_all(dir.path().join("ignored_dir")).expect("ignored_dir");
        fs::write(dir.path().join("ignored_dir/secret.rs"), "fn hidden() {}").expect("ignored");
        fs::write(dir.path().join("app.log"), "needle in log").expect("log");
        fs::write(dir.path().join(".env"), "API_KEY=needle").expect("env");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub struct Engine;\npub fn run_needle() {}\n",
        )
        .expect("lib.rs");

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");
        (dir, guard)
    }

    #[test]
    fn find_files_respects_gitignore_and_hides_sensitive_files() {
        let (_dir, guard) = setup_repo();
        let cancel = AtomicBool::new(false);
        let res = find_files(&guard, "ws", "*", None, None, None, &cancel).expect("find_files");
        let matches: Vec<&str> = res["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();

        assert!(matches.contains(&"src/lib.rs"));
        assert!(!matches.iter().any(|m| m.contains("ignored_dir")));
        assert!(!matches.iter().any(|m| m.ends_with(".log")));
        assert!(!matches.iter().any(|m| m.ends_with(".env")));
    }

    #[test]
    fn search_code_respects_gitignore_and_cancellation() {
        let (_dir, guard) = setup_repo();
        let cancel = AtomicBool::new(false);
        let res = search_code(
            &guard, "ws", "needle", None, false, false, None, None, &cancel,
        )
        .expect("search_code");
        let matches = res["matches"].as_array().expect("matches");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["path"], "src/lib.rs");

        cancel.store(true, Ordering::Relaxed);
        let err = search_code(
            &guard, "ws", "needle", None, false, false, None, None, &cancel,
        )
        .expect_err("cancelled");
        assert!(matches!(err, ToolError::Cancelled));
    }

    #[test]
    fn list_symbols_extracts_rust_definitions() {
        let (_dir, guard) = setup_repo();
        let res = list_symbols(&guard, "ws", "src/lib.rs", None).expect("symbols");
        let syms = res["symbols"].as_array().expect("symbols array");
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0]["name"], "Engine");
        assert_eq!(syms[0]["kind"], "struct");
        assert_eq!(syms[1]["name"], "run_needle");
        assert_eq!(syms[1]["kind"], "function");
    }

    #[test]
    fn find_files_and_search_code_ignore_harness_boundaries_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join(".kilo/skills")).expect("kilo");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::write(
            dir.path().join(".harness.lock"),
            "[harness]\nmode = \"project\"\n\n[boundaries]\ndirs = [\".kilo\", \".opencode\"]\n",
        )
        .expect("harness lock");
        fs::write(
            dir.path().join(".kilo/skills/rule.md"),
            "needle inside harness",
        )
        .expect("kilo file");
        fs::write(dir.path().join("src/main.rs"), "fn main() { /* needle */ }").expect("src file");

        let guard = PathGuard::new(vec![crate::security::path_guard::RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");
        let cancel = AtomicBool::new(false);

        let files = find_files(&guard, "ws", "*", None, None, None, &cancel).expect("find_files");
        let file_matches: Vec<&str> = files["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(file_matches.contains(&"src/main.rs"));
        assert!(!file_matches.iter().any(|p| p.starts_with(".kilo")));

        let code = search_code(
            &guard, "ws", "needle", None, false, false, None, None, &cancel,
        )
        .expect("search_code");
        let code_matches = code["matches"].as_array().expect("matches");
        assert_eq!(code_matches.len(), 1);
        assert_eq!(code_matches[0]["path"], "src/main.rs");
    }
}

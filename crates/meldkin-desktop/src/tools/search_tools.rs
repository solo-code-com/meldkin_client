//! Code search and symbol extraction tools: `find_files`, `search_code`, `list_symbols`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use grep_regex::RegexMatcherBuilder;
use grep_searcher::sinks::UTF8;
use grep_searcher::{BinaryDetection, SearcherBuilder};
use ignore::WalkBuilder;
use regex::Regex;
use serde_json::{json, Value};

use crate::security::path_guard::{is_sensitive_relative_path, PathGuard, RootEntry};
use crate::tools::ToolError;

const DEFAULT_MAX_RESULTS: usize = 100;
const HARD_MAX_RESULTS: usize = 500;
const FILE_LIST_CACHE_MAX_ENTRIES: usize = 32;

struct IndexedFile {
    rel: String,
    mtime: SystemTime,
    size: u64,
}

struct FileListIndex {
    dirs: Vec<(PathBuf, SystemTime)>,
    files: Vec<IndexedFile>,
    markers: Vec<(PathBuf, Option<SystemTime>, u64)>,
}

static FILE_LIST_CACHE: OnceLock<Mutex<HashMap<String, Arc<FileListIndex>>>> = OnceLock::new();

fn index_is_fresh(root_path: &Path, _search_dir: &Path, idx: &FileListIndex) -> bool {
    if idx.dirs.is_empty() {
        return false;
    }
    for (dir_path, recorded_mtime) in &idx.dirs {
        let Ok(meta) = fs::metadata(dir_path) else {
            return false;
        };
        if !meta.is_dir() {
            return false;
        }
        let Ok(mtime) = meta.modified() else {
            return false;
        };
        if mtime != *recorded_mtime {
            return false;
        }
    }

    for (marker_path, recorded_mtime, recorded_size) in &idx.markers {
        match (fs::metadata(marker_path), recorded_mtime) {
            (Ok(meta), Some(expected_mtime)) => {
                let Ok(mtime) = meta.modified() else {
                    return false;
                };
                if mtime != *expected_mtime || meta.len() != *recorded_size {
                    return false;
                }
            }
            (Err(_), None) => {}
            _ => return false,
        }
    }

    for file in &idx.files {
        let full_path = root_path.join(&file.rel);
        let Ok(meta) = fs::symlink_metadata(&full_path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
        let Ok(mtime) = meta.modified() else {
            return false;
        };
        if mtime != file.mtime || meta.len() != file.size {
            return false;
        }
    }

    true
}

fn build_file_list_index(
    root_entry: &RootEntry,
    search_dir: &Path,
    guard: &PathGuard,
) -> Result<FileListIndex, ToolError> {
    let ignored_prefixes = load_harness_ignored_prefixes(&root_entry.path);
    let root_for_filter = root_entry.path.clone();

    let mut walker = WalkBuilder::new(search_dir);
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

    let mut dirs = Vec::new();
    let mut files = Vec::new();

    for result in walker.build() {
        let Ok(entry) = result else {
            continue;
        };
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if let Ok(meta) = entry.metadata() {
                if let Ok(mtime) = meta.modified() {
                    dirs.push((entry.path().to_path_buf(), mtime));
                }
            }
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Some(rel_str) = normalize_rel(&root_entry.path, entry.path()) else {
            continue;
        };
        if guard.is_protected_path(entry.path()) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        files.push(IndexedFile {
            rel: rel_str,
            mtime,
            size: meta.len(),
        });
    }

    let mut markers = Vec::with_capacity(2);
    for marker_name in [".gitignore", ".harness.lock"] {
        let marker_path = root_entry.path.join(marker_name);
        let (mtime, size) = match fs::metadata(&marker_path) {
            Ok(meta) => (meta.modified().ok(), meta.len()),
            Err(_) => (None, 0),
        };
        markers.push((marker_path, mtime, size));
    }

    Ok(FileListIndex {
        dirs,
        files,
        markers,
    })
}

fn get_file_list(
    root_entry: &RootEntry,
    search_dir: &Path,
    guard: &PathGuard,
) -> Result<Arc<FileListIndex>, ToolError> {
    let key = format!("{}|{}", root_entry.path.display(), search_dir.display());
    let cache = FILE_LIST_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    let cached = {
        let map = cache.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&key).cloned()
    };

    if let Some(existing) = cached {
        if index_is_fresh(&root_entry.path, search_dir, &existing) {
            return Ok(existing);
        }
    }

    let built = Arc::new(build_file_list_index(root_entry, search_dir, guard)?);
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > FILE_LIST_CACHE_MAX_ENTRIES {
        map.clear();
    }
    map.insert(key, Arc::clone(&built));
    Ok(built)
}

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

    let index = get_file_list(root_entry, &search_dir, guard)?;

    let mut matches = Vec::new();
    let mut truncated = false;

    for entry in &index.files {
        if cancel.load(Ordering::Relaxed) {
            return Err(ToolError::Cancelled);
        }
        let full_path = root_entry.path.join(&entry.rel);
        if guard.is_protected_path(&full_path) {
            continue;
        }
        let file_name = Path::new(&entry.rel)
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        if glob_matches(pattern, &entry.rel) || glob_matches(pattern, &file_name) {
            if matches.len() >= cap {
                truncated = true;
                break;
            }
            matches.push(entry.rel.clone());
        }
    }

    Ok(json!({
        "root": root,
        "pattern": pattern,
        "matches": matches,
        "truncated": truncated,
    }))
}

fn format_line_text(raw: &str, max_line_chars: Option<usize>) -> String {
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    let Some(limit) = max_line_chars else {
        return trimmed.to_owned();
    };
    let mut chars = trimmed.chars();
    let prefix: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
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
    context_lines: Option<usize>,
    max_line_chars: Option<usize>,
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
    let effective_context = context_lines.unwrap_or(0).min(3);
    let effective_max_line_chars = max_line_chars.map(|n| n.clamp(40, 400));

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

    let index = get_file_list(root_entry, &search_dir, guard)?;

    let mut matches = Vec::new();
    let mut truncated = false;

    for entry in &index.files {
        if cancel.load(Ordering::Relaxed) {
            return Err(ToolError::Cancelled);
        }
        let full_path = root_entry.path.join(&entry.rel);
        if guard.is_protected_path(&full_path) {
            continue;
        }

        let mut cached_lines: Option<Option<Vec<String>>> = None;

        let _ = searcher.search_path(
            &matcher,
            &full_path,
            UTF8(|line_num, line_text| {
                if cancel.load(Ordering::Relaxed) {
                    return Ok(false);
                }
                if matches.len() >= cap {
                    truncated = true;
                    return Ok(false);
                }
                let mut entry_obj = json!({
                    "path": entry.rel,
                    "line": line_num,
                    "text": format_line_text(line_text, effective_max_line_chars),
                });
                if effective_context > 0 {
                    let lines_opt = cached_lines.get_or_insert_with(|| {
                        fs::read_to_string(&full_path)
                            .ok()
                            .map(|raw| raw.lines().map(ToOwned::to_owned).collect::<Vec<String>>())
                    });
                    if let Some(lines) = lines_opt {
                        let line_idx = (line_num as usize).saturating_sub(1);
                        let start_idx = line_idx.saturating_sub(effective_context);
                        let end_idx =
                            (line_idx + effective_context).min(lines.len().saturating_sub(1));
                        if !lines.is_empty() && start_idx <= end_idx && start_idx < lines.len() {
                            let ctx: Vec<Value> = (start_idx..=end_idx)
                                .map(|idx| {
                                    json!({
                                        "line": idx + 1,
                                        "text": format_line_text(
                                            &lines[idx],
                                            effective_max_line_chars
                                        ),
                                    })
                                })
                                .collect();
                            entry_obj["context"] = Value::Array(ctx);
                        }
                    }
                }
                matches.push(entry_obj);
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
    max_results: Option<usize>,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    let resolved = guard.resolve_path(root, path, allowed_roots)?;
    let content = fs::read_to_string(&resolved)
        .map_err(|err| ToolError::InvalidParams(format!("unable to read UTF-8 source: {err}")))?;
    let cap = max_results
        .unwrap_or(HARD_MAX_RESULTS)
        .clamp(1, HARD_MAX_RESULTS);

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
    let mut truncated = false;
    'lines: for (idx, line) in content.lines().enumerate() {
        for (kind, re) in &patterns {
            if let Some(caps) = re.captures(line) {
                if let Some(name) = caps.get(1) {
                    if symbols.len() >= cap {
                        truncated = true;
                        break 'lines;
                    }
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
        "truncated": truncated,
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
            &guard, "ws", "needle", None, false, false, None, None, None, None, &cancel,
        )
        .expect("search_code");
        let matches = res["matches"].as_array().expect("matches");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["path"], "src/lib.rs");

        cancel.store(true, Ordering::Relaxed);
        let err = search_code(
            &guard, "ws", "needle", None, false, false, None, None, None, None, &cancel,
        )
        .expect_err("cancelled");
        assert!(matches!(err, ToolError::Cancelled));
    }

    #[test]
    fn list_symbols_extracts_rust_definitions() {
        let (_dir, guard) = setup_repo();
        let res = list_symbols(&guard, "ws", "src/lib.rs", None, None).expect("symbols");
        let syms = res["symbols"].as_array().expect("symbols array");
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0]["name"], "Engine");
        assert_eq!(syms[0]["kind"], "struct");
        assert_eq!(syms[1]["name"], "run_needle");
        assert_eq!(syms[1]["kind"], "function");
        assert_eq!(res["truncated"], false);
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
            &guard, "ws", "needle", None, false, false, None, None, None, None, &cancel,
        )
        .expect("search_code");
        let code_matches = code["matches"].as_array().expect("matches");
        assert_eq!(code_matches.len(), 1);
        assert_eq!(code_matches[0]["path"], "src/main.rs");
    }

    #[test]
    fn search_code_includes_context_lines_when_requested() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::write(
            dir.path().join("src/sample.rs"),
            "fn before() {}\nfn target_needle() {}\nfn after() {}\n",
        )
        .expect("write sample.rs");

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");
        let cancel = AtomicBool::new(false);

        let res = search_code(
            &guard,
            "ws",
            "target_needle",
            None,
            false,
            false,
            None,
            Some(1),
            None,
            None,
            &cancel,
        )
        .expect("search_code");
        let matches = res["matches"].as_array().expect("matches");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["line"], 2);
        let ctx = matches[0]["context"].as_array().expect("context array");
        assert_eq!(ctx.len(), 3);
        assert_eq!(ctx[0]["line"], 1);
        assert_eq!(ctx[0]["text"], "fn before() {}");
        assert_eq!(ctx[1]["line"], 2);
        assert_eq!(ctx[1]["text"], "fn target_needle() {}");
        assert_eq!(ctx[2]["line"], 3);
        assert_eq!(ctx[2]["text"], "fn after() {}");
    }

    #[test]
    fn search_code_truncates_long_lines_with_ellipsis() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        let long_line = format!("let marker = \"{}\";", "x".repeat(120));
        fs::write(dir.path().join("src/long.rs"), &long_line).expect("write long.rs");

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");
        let cancel = AtomicBool::new(false);

        let res = search_code(
            &guard,
            "ws",
            "marker",
            None,
            false,
            false,
            None,
            None,
            Some(40),
            None,
            &cancel,
        )
        .expect("search_code");
        let matches = res["matches"].as_array().expect("matches");
        assert_eq!(matches.len(), 1);
        let text = matches[0]["text"].as_str().expect("text");
        assert!(text.chars().count() <= 41);
        assert!(text.ends_with('…'));
    }

    #[test]
    fn list_symbols_truncates_at_max_results() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::write(
            dir.path().join("src/many.rs"),
            "fn one() {}\nfn two() {}\nfn three() {}\nfn four() {}\n",
        )
        .expect("write many.rs");

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");

        let res = list_symbols(&guard, "ws", "src/many.rs", Some(2), None).expect("symbols");
        let syms = res["symbols"].as_array().expect("symbols array");
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0]["name"], "one");
        assert_eq!(syms[1]["name"], "two");
        assert_eq!(res["truncated"], true);
    }

    #[test]
    fn find_files_rebuilds_cache_when_new_file_is_created() {
        let (dir, guard) = setup_repo();
        let cancel = AtomicBool::new(false);

        let first = find_files(&guard, "ws", "*", None, None, None, &cancel).expect("first");
        let first_matches: Vec<&str> = first["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!first_matches.contains(&"src/new_file.rs"));

        fs::write(
            dir.path().join("src/new_file.rs"),
            "pub fn newly_added() {}\n",
        )
        .expect("write new_file.rs");

        let second = find_files(&guard, "ws", "*", None, None, None, &cancel).expect("second");
        let second_matches: Vec<&str> = second["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(second_matches.contains(&"src/new_file.rs"));
    }

    #[test]
    fn search_code_rebuilds_cache_when_file_is_overwritten() {
        let (dir, guard) = setup_repo();
        let cancel = AtomicBool::new(false);

        let first = search_code(
            &guard,
            "ws",
            "fresh_token_xyz",
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            &cancel,
        )
        .expect("first search");
        assert!(first["matches"].as_array().expect("matches").is_empty());

        fs::write(
            dir.path().join("src/lib.rs"),
            "pub struct Engine;\npub fn fresh_token_xyz() {}\n",
        )
        .expect("overwrite lib.rs");

        let second = search_code(
            &guard,
            "ws",
            "fresh_token_xyz",
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            &cancel,
        )
        .expect("second search");
        let matches = second["matches"].as_array().expect("matches");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["path"], "src/lib.rs");
    }

    #[test]
    fn find_files_excludes_symlinks_pointing_outside_root() {
        let outside_dir = tempfile::tempdir().expect("outside tempdir");
        let outside_file = outside_dir.path().join("outside_secret.txt");
        fs::write(&outside_file, "secret").expect("write outside");

        let (dir, guard) = setup_repo();
        let link_path = dir.path().join("src/escape_link.txt");

        #[cfg(windows)]
        let sym_res = std::os::windows::fs::symlink_file(&outside_file, &link_path);
        #[cfg(unix)]
        let sym_res = std::os::unix::fs::symlink(&outside_file, &link_path);

        if let Err(err) = sym_res {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return;
            }
            #[cfg(windows)]
            if err.raw_os_error() == Some(1314) {
                return;
            }
            panic!("unexpected symlink error: {err}");
        }

        let cancel = AtomicBool::new(false);
        let res = find_files(&guard, "ws", "*", None, None, None, &cancel).expect("find_files");
        let matches: Vec<&str> = res["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!matches.iter().any(|m| m.contains("escape_link")));
    }

    #[test]
    fn find_files_never_returns_env_created_after_initial_index() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::write(dir.path().join("src/lib.rs"), "pub fn ok() {}\n").expect("lib.rs");

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");
        let cancel = AtomicBool::new(false);

        let first = find_files(&guard, "ws", "*", None, None, None, &cancel).expect("first");
        assert!(first["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .any(|v| v.as_str() == Some("src/lib.rs")));

        fs::write(dir.path().join(".env"), "SECRET=123").expect("write .env");

        let second = find_files(&guard, "ws", "*", None, None, None, &cancel).expect("second");
        let second_matches: Vec<&str> = second["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!second_matches.iter().any(|m| m.ends_with(".env")));
    }
}

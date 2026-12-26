//! Filesystem read-only tools: `list_roots`, `list_dir`, `read_file`,
//! `read_file_lines`, and `read_code_batch`.

use std::fs;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::security::path_guard::{is_sensitive_relative_path, PathGuard};
use crate::tools::ToolError;

const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub struct BatchReadItem {
    pub path: String,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
}

pub fn list_roots(guard: &PathGuard, allowed_roots: Option<&[String]>) -> Value {
    let roots: Vec<Value> = guard
        .visible_roots(allowed_roots)
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "path": r.path.to_string_lossy(),
            })
        })
        .collect();
    json!({ "roots": roots })
}

pub fn list_dir(
    guard: &PathGuard,
    root: &str,
    path: Option<&str>,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    let rel = path.unwrap_or(".");
    let dir_path = guard.resolve_path(root, rel, allowed_roots)?;
    let root_entry = guard.resolve_root(root, allowed_roots)?;

    let mut entries = Vec::new();
    for entry_res in fs::read_dir(&dir_path)? {
        let entry = entry_res?;
        let entry_path = entry.path();
        if let Ok(rel_to_root) = entry_path.strip_prefix(&root_entry.path) {
            if is_sensitive_relative_path(rel_to_root) {
                continue;
            }
        }
        if guard.is_protected_path(&entry_path) {
            continue;
        }
        let file_type = entry.file_type()?;
        let kind = if file_type.is_dir() {
            "dir"
        } else if file_type.is_file() {
            "file"
        } else {
            "other"
        };
        let size_bytes = if file_type.is_file() {
            entry.metadata().map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        entries.push(json!({
            "name": entry.file_name().to_string_lossy(),
            "kind": kind,
            "size_bytes": size_bytes,
        }));
    }

    entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    Ok(json!({
        "root": root,
        "path": rel,
        "entries": entries,
    }))
}

pub fn read_file(
    guard: &PathGuard,
    root: &str,
    path: &str,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    let resolved = guard.resolve_path(root, path, allowed_roots)?;
    let text = read_utf8_capped(&resolved)?;
    Ok(json!({
        "root": root,
        "path": path,
        "content": text,
    }))
}

pub fn read_file_lines(
    guard: &PathGuard,
    root: &str,
    path: &str,
    start_line: usize,
    end_line: usize,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    if start_line == 0 || end_line < start_line {
        return Err(ToolError::InvalidParams(
            "start_line must be >= 1 and end_line >= start_line".to_owned(),
        ));
    }
    let resolved = guard.resolve_path(root, path, allowed_roots)?;
    let text = read_utf8_capped(&resolved)?;
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();

    if start_line > total_lines {
        return Ok(json!({
            "root": root,
            "path": path,
            "start_line": start_line,
            "end_line": start_line.saturating_sub(1),
            "total_lines": total_lines,
            "content": "",
        }));
    }

    let actual_end = end_line.min(total_lines);
    let slice = lines[start_line - 1..actual_end].join("\n");

    Ok(json!({
        "root": root,
        "path": path,
        "start_line": start_line,
        "end_line": actual_end,
        "total_lines": total_lines,
        "content": slice,
    }))
}

pub fn read_code_batch(
    guard: &PathGuard,
    root: &str,
    requests: &[BatchReadItem],
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    if requests.is_empty() || requests.len() > 20 {
        return Err(ToolError::InvalidParams(
            "requests must contain between 1 and 20 items".to_owned(),
        ));
    }

    let mut results = Vec::with_capacity(requests.len());
    for item in requests {
        let item_result = match (item.start_line, item.end_line) {
            (Some(s), Some(e)) => read_file_lines(guard, root, &item.path, s, e, allowed_roots),
            (Some(s), None) => {
                read_file_lines(guard, root, &item.path, s, usize::MAX, allowed_roots)
            }
            (None, Some(e)) => read_file_lines(guard, root, &item.path, 1, e, allowed_roots),
            (None, None) => read_file(guard, root, &item.path, allowed_roots),
        };

        match item_result {
            Ok(val) => results.push(val),
            Err(err) => results.push(json!({
                "path": item.path,
                "error": err.to_string(),
            })),
        }
    }

    Ok(json!({
        "root": root,
        "results": results,
    }))
}

fn read_utf8_capped(path: &std::path::Path) -> Result<String, ToolError> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_READ_BYTES {
        return Err(ToolError::InvalidParams(format!(
            "file exceeds maximum readable size of {} bytes",
            MAX_READ_BYTES
        )));
    }
    let bytes = fs::read(path)?;
    String::from_utf8(bytes)
        .map_err(|_| ToolError::InvalidParams("file is not valid UTF-8 text".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::path_guard::RootEntry;

    fn setup_guard() -> (tempfile::TempDir, PathGuard) {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("create src");
        fs::write(
            dir.path().join("src/main.rs"),
            "line 1\nline 2\nline 3\nline 4\n",
        )
        .expect("write main.rs");
        fs::write(dir.path().join(".env"), "SECRET=123").expect("write .env");

        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: dir.path().to_path_buf(),
        }])
        .expect("guard");
        (dir, guard)
    }

    #[test]
    fn list_dir_hides_sensitive_files() {
        let (_dir, guard) = setup_guard();
        let res = list_dir(&guard, "ws", None, None).expect("list_dir");
        let names: Vec<&str> = res["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(names, vec!["src"]);
    }

    #[test]
    fn read_file_lines_slices_inclusively() {
        let (_dir, guard) = setup_guard();
        let res = read_file_lines(&guard, "ws", "src/main.rs", 2, 3, None).expect("lines");
        assert_eq!(res["start_line"], 2);
        assert_eq!(res["end_line"], 3);
        assert_eq!(res["total_lines"], 4);
        assert_eq!(res["content"], "line 2\nline 3");
    }

    #[test]
    fn read_code_batch_enforces_path_guard_per_item() {
        let (_dir, guard) = setup_guard();
        let res = read_code_batch(
            &guard,
            "ws",
            &[
                BatchReadItem {
                    path: "src/main.rs".to_owned(),
                    start_line: Some(1),
                    end_line: Some(2),
                },
                BatchReadItem {
                    path: ".env".to_owned(),
                    start_line: None,
                    end_line: None,
                },
            ],
            None,
        )
        .expect("batch");

        let items = res["results"].as_array().expect("results");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["content"], "line 1\nline 2");
        assert!(items[1]["error"]
            .as_str()
            .expect("error")
            .contains("sensitive"));
    }
}

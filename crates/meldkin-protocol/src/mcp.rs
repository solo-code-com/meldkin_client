//! Canonical definitions and JSON Schemas for the 12 Meldkin MCP tools.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::envelope::{SCOPE_INBOX, SCOPE_READ};

pub const TOOL_LIST_ROOTS: &str = "list_roots";
pub const TOOL_LIST_DIR: &str = "list_dir";
pub const TOOL_READ_FILE: &str = "read_file";
pub const TOOL_READ_FILE_LINES: &str = "read_file_lines";
pub const TOOL_READ_CODE_BATCH: &str = "read_code_batch";
pub const TOOL_FIND_FILES: &str = "find_files";
pub const TOOL_LIST_SYMBOLS: &str = "list_symbols";
pub const TOOL_SEARCH_CODE: &str = "search_code";
pub const TOOL_GIT_AUDIT: &str = "git_audit";
pub const TOOL_SUBMIT_TASK_SPEC: &str = "submit_task_spec";
pub const TOOL_LIST_SKILLS: &str = "list_skills";
pub const TOOL_GET_SKILL_INSTRUCTIONS: &str = "get_skill_instructions";

/// Ordered list of all 12 standardized MCP tool names.
pub const ALL_TOOL_NAMES: [&str; 12] = [
    TOOL_LIST_ROOTS,
    TOOL_LIST_DIR,
    TOOL_READ_FILE,
    TOOL_READ_FILE_LINES,
    TOOL_READ_CODE_BATCH,
    TOOL_FIND_FILES,
    TOOL_LIST_SYMBOLS,
    TOOL_SEARCH_CODE,
    TOOL_GIT_AUDIT,
    TOOL_SUBMIT_TASK_SPEC,
    TOOL_LIST_SKILLS,
    TOOL_GET_SKILL_INSTRUCTIONS,
];

/// MCP `Tool` descriptor serialized with `inputSchema` per MCP specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Returns the required OAuth/MCP scope for a given tool name.
pub fn required_scope(tool_name: &str) -> &'static str {
    if is_inbox_tool(tool_name) {
        SCOPE_INBOX
    } else {
        SCOPE_READ
    }
}

/// Returns `true` for tools that write into the isolated inbox directory.
pub fn is_inbox_tool(tool_name: &str) -> bool {
    tool_name == TOOL_SUBMIT_TASK_SPEC
}

/// Returns all 12 canonical MCP tool definitions with JSON Schemas.
pub fn all_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: TOOL_LIST_ROOTS.to_owned(),
            description: "List workspace roots configured on the connected desktop device."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_LIST_DIR.to_owned(),
            description: "List entries in a directory under an allowed workspace root.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "path": { "type": "string", "description": "Relative directory path (default '.')." }
                },
                "required": ["root"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_READ_FILE.to_owned(),
            description: "Read the text contents of a file under an allowed workspace root."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "path": { "type": "string", "description": "Relative file path." },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "required": ["root", "path"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_READ_FILE_LINES.to_owned(),
            description: "Read an inclusive 1-based line range from a file.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "path": { "type": "string", "description": "Relative file path." },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["root", "path", "start_line", "end_line"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_READ_CODE_BATCH.to_owned(),
            description: "Read multiple files or line slices in a single round-trip.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "requests": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "start_line": { "type": "integer", "minimum": 1 },
                                "end_line": { "type": "integer", "minimum": 1 }
                            },
                            "required": ["path"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["root", "requests"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_FIND_FILES.to_owned(),
            description:
                "Find files matching a glob or substring pattern while respecting .gitignore."
                    .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "pattern": { "type": "string", "description": "File name or glob pattern." },
                    "path": { "type": "string", "description": "Optional relative subdirectory." },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "required": ["root", "pattern"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_LIST_SYMBOLS.to_owned(),
            description:
                "Extract top-level symbols (functions, types, classes) from a source file."
                    .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "path": { "type": "string", "description": "Relative file path." },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "required": ["root", "path"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_SEARCH_CODE.to_owned(),
            description:
                "Search file contents using regex or literal text while respecting .gitignore."
                    .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "query": { "type": "string", "description": "Search pattern." },
                    "path": { "type": "string", "description": "Optional relative subdirectory." },
                    "is_regex": { "type": "boolean" },
                    "case_sensitive": { "type": "boolean" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "context_lines": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "max_line_chars": { "type": "integer", "minimum": 40, "maximum": 400 }
                },
                "required": ["root", "query"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_GIT_AUDIT.to_owned(),
            description: "Run safe read-only git inspection (status, log, diff, diff_stat)."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Configured root alias or ID." },
                    "mode": {
                        "type": "string",
                        "enum": ["status", "log", "diff", "diff_stat"]
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "target": { "type": "string", "description": "Optional relative path or ref." }
                },
                "required": ["root", "mode"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_SUBMIT_TASK_SPEC.to_owned(),
            description: "Write a task specification into the isolated desktop inbox directory."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "root": { "type": "string", "description": "Optional target root alias or ID." },
                    "body": { "type": "string", "minLength": 1 }
                },
                "required": ["title", "body"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_LIST_SKILLS.to_owned(),
            description: "List enabled local skills, or pass 'query' in Smart Skill mode to search local and imported GitHub skill packs and auto-install the best match via get_skill_instructions."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional task keywords to search matching skills in Smart Skill mode."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 25,
                        "description": "Max skills to return when searching with query (default 8)."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: TOOL_GET_SKILL_INSTRUCTIONS.to_owned(),
            description: "Fetch the full SKILL.md instructions for an enabled skill by ID."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "skill_id": { "type": "string", "minLength": 1 },
                    "resource_path": {
                        "type": "string",
                        "description": "Optional relative path to a supplementary file inside the skill (e.g. references/guide.md)."
                    }
                },
                "required": ["skill_id"],
                "additionalProperties": false
            }),
        },
    ]
}

/// Finds a canonical MCP tool definition by name.
pub fn find_tool(name: &str) -> Option<ToolDefinition> {
    all_tools().into_iter().find(|tool| tool.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn exposes_exactly_twelve_unique_tools() {
        let tools = all_tools();
        assert_eq!(tools.len(), 12);

        let names: HashSet<&str> = tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names.len(), 12);

        for expected in ALL_TOOL_NAMES {
            assert!(names.contains(expected), "missing tool {expected}");
        }
    }

    #[test]
    fn serializes_input_schema_in_camelcase() {
        let tool = find_tool(TOOL_READ_FILE).expect("read_file tool");
        let value = serde_json::to_value(&tool).expect("serialize tool definition");
        assert!(value.get("inputSchema").is_some());
        assert!(value.get("input_schema").is_none());
        assert_eq!(value["inputSchema"]["type"], "object");
    }

    #[test]
    fn all_tool_schemas_are_objects() {
        for tool in all_tools() {
            assert_eq!(
                tool.input_schema["type"], "object",
                "schema for {} must be an object",
                tool.name
            );
        }
    }

    #[test]
    fn scopes_match_read_and_inbox_policy() {
        for name in ALL_TOOL_NAMES {
            if name == TOOL_SUBMIT_TASK_SPEC {
                assert!(is_inbox_tool(name));
                assert_eq!(required_scope(name), SCOPE_INBOX);
            } else {
                assert!(!is_inbox_tool(name));
                assert_eq!(required_scope(name), SCOPE_READ);
            }
        }
    }
}

//! Skill catalog discovery (`SKILL.md` frontmatter + optional `manifest.json`),
//! `list_skills`, and `get_skill_instructions`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use meldkin_protocol::skill::{SkillInstructionsResponse, SkillManifest, SkillSummary, SkillTier};
use serde_json::{json, Value};

use crate::paths::AppPaths;
use crate::security::path_guard::{is_sensitive_relative_path, resolve_path_in_dir};
use crate::skill_packs::{
    fetch_skill_from_packs, score_fields, search_pack_skills, tokenize_query,
};
use crate::tools::{ToolContext, ToolError};

const MAX_SCAN_DEPTH: usize = 3;

/// Returns internal `DATA_DIR` paths that skill discovery and skill tools must never expose.
pub fn skill_protected_paths(paths: &AppPaths) -> Vec<PathBuf> {
    vec![
        paths.project_memory_dir(),
        paths.inbox_dir(),
        paths.config_path(),
        paths.roots_path(),
        paths.skills_state_path(),
        paths.inbox_state_path(),
        paths.audit_log_path(),
        paths.skill_packs_manifest_path(),
        paths.pending_pair_recovery_path(),
    ]
}

fn canonicalize_path_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

fn is_protected_skill_path(
    candidate: &Path,
    canon_protected: &[PathBuf],
    canon_packs_dir: Option<&Path>,
    is_skill_dir: bool,
) -> bool {
    let resolved = canonicalize_path_best_effort(candidate);
    if canon_protected.iter().any(|p| resolved.starts_with(p)) {
        return true;
    }
    if let Some(packs_root) = canon_packs_dir {
        if let Ok(rel) = resolved.strip_prefix(packs_root) {
            let comps: Vec<_> = rel.components().collect();
            let is_managed_layout = comps.len() >= 3
                && comps.get(1).and_then(|c| c.as_os_str().to_str()) == Some("skills");
            if is_skill_dir {
                // Managed pack skills live at `skills-packs/<pack_id>/skills/<skill_id>` (3 components).
                if !is_managed_layout || comps.len() != 3 {
                    return true;
                }
            } else {
                // Files inside managed pack skills live at `skills-packs/<pack_id>/skills/<skill_id>/<file...>` (4+ components).
                if !is_managed_layout
                    || comps.len() < 4
                    || rel
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("skills_index.json"))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Loaded skill entry with its directory on disk and enabled state.
#[derive(Debug, Clone)]
pub struct LoadedSkill {
    pub manifest: SkillManifest,
    pub dir: PathBuf,
    pub enabled: bool,
    pub available_resources: Vec<String>,
}

/// Discovers skills across one or more catalog directories (up to 3 levels deep).
pub fn load_skills(
    catalog_dirs: &[PathBuf],
    enabled_overrides: Option<&HashSet<String>>,
) -> Vec<LoadedSkill> {
    load_skills_with_policy(catalog_dirs, enabled_overrides, &[], None)
}

/// Discovers skills while enforcing `AppPaths` internal `DATA_DIR` boundaries.
pub fn load_skills_for_app(
    paths: &AppPaths,
    catalog_dirs: &[PathBuf],
    enabled_overrides: Option<&HashSet<String>>,
) -> Vec<LoadedSkill> {
    let protected = skill_protected_paths(paths);
    let packs_dir = paths.skill_packs_dir();
    load_skills_with_policy(
        catalog_dirs,
        enabled_overrides,
        &protected,
        Some(&packs_dir),
    )
}

fn load_skills_with_policy(
    catalog_dirs: &[PathBuf],
    enabled_overrides: Option<&HashSet<String>>,
    protected_paths: &[PathBuf],
    skill_packs_dir: Option<&Path>,
) -> Vec<LoadedSkill> {
    let canon_protected: Vec<PathBuf> = protected_paths
        .iter()
        .map(|p| canonicalize_path_best_effort(p))
        .collect();
    let canon_packs = skill_packs_dir.map(canonicalize_path_best_effort);
    let mut by_id: BTreeMap<String, LoadedSkill> = BTreeMap::new();

    for base_dir in catalog_dirs {
        if !base_dir.is_dir() {
            continue;
        }
        let Ok(canon_base) = fs::canonicalize(base_dir) else {
            continue;
        };
        let mut skill_dirs = Vec::new();
        collect_skill_dirs(&canon_base, 0, &canon_protected, &mut skill_dirs);

        for skill_dir in skill_dirs {
            if let Some(loaded) = load_single_skill_checked(
                &skill_dir,
                enabled_overrides,
                &canon_protected,
                canon_packs.as_deref(),
            ) {
                by_id.insert(loaded.manifest.id.clone(), loaded);
            }
        }
    }

    by_id.into_values().collect()
}

fn collect_skill_dirs(
    dir: &Path,
    depth: usize,
    canon_protected: &[PathBuf],
    out: &mut Vec<PathBuf>,
) {
    let canon_dir = canonicalize_path_best_effort(dir);
    if canon_protected.iter().any(|p| canon_dir.starts_with(p)) {
        return;
    }
    if depth > 0 && dir.join("SKILL.md").is_file() {
        out.push(canon_dir);
        return;
    }
    if depth >= MAX_SCAN_DEPTH {
        return;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name == ".git" || name == "node_modules" || name == "target" {
                continue;
            }
            collect_skill_dirs(&entry.path(), depth + 1, canon_protected, out);
        }
    }
}

fn load_single_skill_checked(
    skill_dir: &Path,
    enabled_overrides: Option<&HashSet<String>>,
    canon_protected: &[PathBuf],
    canon_packs_dir: Option<&Path>,
) -> Option<LoadedSkill> {
    let canon_skill_dir = fs::canonicalize(skill_dir).ok()?;
    if is_protected_skill_path(&canon_skill_dir, canon_protected, canon_packs_dir, true) {
        return None;
    }

    let safe_md = resolve_path_in_dir(&canon_skill_dir, "SKILL.md").ok()?;
    if is_protected_skill_path(&safe_md, canon_protected, canon_packs_dir, false) {
        return None;
    }
    let raw_md = fs::read_to_string(&safe_md).ok()?;
    let frontmatter = parse_frontmatter(&raw_md);

    let dir_id = canon_skill_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("skill")
        .to_owned();

    let mut manifest = SkillManifest {
        id: dir_id.clone(),
        name: frontmatter.name.unwrap_or_else(|| dir_id.clone()),
        version: frontmatter.version.unwrap_or_else(|| "0.1.0".to_owned()),
        description: frontmatter.description.unwrap_or_default(),
        category: frontmatter.category,
        tags: frontmatter.tags,
        default_enabled: false,
        tier: SkillTier::Free,
        required_tools: Vec::new(),
        allowed_tools: frontmatter.allowed_tools,
    };

    if let Ok(safe_manifest) = resolve_path_in_dir(&canon_skill_dir, "manifest.json") {
        if !is_protected_skill_path(&safe_manifest, canon_protected, canon_packs_dir, false)
            && safe_manifest.is_file()
        {
            if let Ok(raw_json) = fs::read_to_string(&safe_manifest) {
                if let Ok(parsed) = serde_json::from_str::<SkillManifest>(&raw_json) {
                    manifest.id = parsed.id;
                    manifest.name = parsed.name;
                    manifest.version = parsed.version;
                    manifest.description = parsed.description;
                    if parsed.category.is_some() {
                        manifest.category = parsed.category;
                    }
                    if !parsed.tags.is_empty() {
                        manifest.tags = parsed.tags;
                    }
                    manifest.default_enabled = parsed.default_enabled;
                    manifest.tier = parsed.tier;
                    if !parsed.required_tools.is_empty() {
                        manifest.required_tools = parsed.required_tools;
                    }
                    if !parsed.allowed_tools.is_empty() {
                        manifest.allowed_tools = parsed.allowed_tools;
                    }
                }
            }
        }
    }

    let enabled = match enabled_overrides {
        Some(set) => set.contains(&manifest.id),
        None => manifest.default_enabled,
    };

    let available_resources = list_references(&canon_skill_dir, canon_protected, canon_packs_dir);

    Some(LoadedSkill {
        manifest,
        dir: canon_skill_dir,
        enabled,
        available_resources,
    })
}

fn list_references(
    skill_dir: &Path,
    canon_protected: &[PathBuf],
    canon_packs_dir: Option<&Path>,
) -> Vec<String> {
    let refs_dir = skill_dir.join("references");
    if !refs_dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    collect_files_recursive(
        skill_dir,
        &refs_dir,
        canon_protected,
        canon_packs_dir,
        &mut out,
    );
    out.sort();
    out
}

fn collect_files_recursive(
    skill_root: &Path,
    dir: &Path,
    canon_protected: &[PathBuf],
    canon_packs_dir: Option<&Path>,
    out: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let canon_sub = canonicalize_path_best_effort(&path);
            if canon_sub.starts_with(skill_root)
                && !canon_protected.iter().any(|p| canon_sub.starts_with(p))
            {
                collect_files_recursive(skill_root, &path, canon_protected, canon_packs_dir, out);
            }
        } else if ft.is_file() {
            let Ok(canon_file) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon_file.starts_with(skill_root)
                || is_protected_skill_path(&canon_file, canon_protected, canon_packs_dir, false)
            {
                continue;
            }
            if let Ok(rel) = canon_file.strip_prefix(skill_root) {
                if !is_sensitive_relative_path(rel) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct FrontmatterData {
    name: Option<String>,
    description: Option<String>,
    version: Option<String>,
    category: Option<String>,
    tags: Vec<String>,
    allowed_tools: Vec<String>,
}

/// Lightweight YAML frontmatter parser supporting single-line scalars,
/// multi-line indented values, inline lists (`[a, b]`), and block lists (`- item`).
fn parse_frontmatter(markdown: &str) -> FrontmatterData {
    let mut data = FrontmatterData::default();
    let normalized = markdown.replace("\r\n", "\n");
    let mut lines = normalized.lines();

    let Some(first) = lines.next() else {
        return data;
    };
    if first.trim() != "---" {
        return data;
    }

    let mut fm_lines = Vec::new();
    let mut found_end = false;
    for line in lines {
        if line.trim() == "---" {
            found_end = true;
            break;
        }
        fm_lines.push(line);
    }
    if !found_end {
        return data;
    }

    let mut current_key: Option<String> = None;
    let mut current_scalar_parts: Vec<String> = Vec::new();
    let mut current_list: Vec<String> = Vec::new();
    let mut in_list = false;

    let flush_key = |data: &mut FrontmatterData,
                     key: Option<String>,
                     scalar_parts: &mut Vec<String>,
                     list: &mut Vec<String>,
                     in_list: bool| {
        let Some(k) = key else {
            scalar_parts.clear();
            list.clear();
            return;
        };
        if in_list {
            let items = std::mem::take(list);
            match k.as_str() {
                "allowed-tools" | "allowed_tools" => data.allowed_tools = items,
                "tags" => data.tags = items,
                _ => {}
            }
            scalar_parts.clear();
            return;
        }

        let joined = scalar_parts.join(" ").trim().to_owned();
        scalar_parts.clear();
        if joined.is_empty() {
            return;
        }
        match k.as_str() {
            "name" => data.name = Some(joined),
            "description" => data.description = Some(joined),
            "version" => data.version = Some(joined),
            "category" => data.category = Some(joined),
            "allowed-tools" | "allowed_tools" => {
                data.allowed_tools = parse_inline_or_delimited_list(&joined);
            }
            "tags" => {
                data.tags = parse_inline_or_delimited_list(&joined);
            }
            _ => {}
        }
    };

    for raw_line in fm_lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if is_indented {
            if let Some(item) = trimmed.strip_prefix("- ") {
                in_list = true;
                current_list.push(unquote(item.trim()));
            } else if current_key.as_deref() == Some("metadata") {
                // Nested metadata subkey (e.g. `  version: "1.0.0"`).
                if let Some((sub_k, sub_v)) = trimmed.split_once(':') {
                    if sub_k.trim() == "version" && data.version.is_none() {
                        let v = unquote(sub_v.trim());
                        if !v.is_empty() {
                            data.version = Some(v);
                        }
                    }
                }
            } else if current_key.is_some() && !in_list {
                current_scalar_parts.push(unquote(trimmed));
            }
            continue;
        }

        if let Some((k, v)) = raw_line.split_once(':') {
            flush_key(
                &mut data,
                current_key.take(),
                &mut current_scalar_parts,
                &mut current_list,
                in_list,
            );
            in_list = false;

            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            current_key = Some(key);

            if val.starts_with('[') && val.ends_with(']') {
                in_list = true;
                current_list = parse_inline_or_delimited_list(val);
            } else if !matches!(val, "" | "|" | ">" | "|-" | ">-") {
                current_scalar_parts.push(unquote(val));
            }
        }
    }

    flush_key(
        &mut data,
        current_key.take(),
        &mut current_scalar_parts,
        &mut current_list,
        in_list,
    );

    data
}

fn unquote(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_inline_or_delimited_list(raw: &str) -> Vec<String> {
    let inner = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if inner.is_empty() {
        return Vec::new();
    }
    if inner.contains(',') {
        inner
            .split(',')
            .map(unquote)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        inner
            .split_whitespace()
            .map(unquote)
            .filter(|s| !s.is_empty())
            .collect()
    }
}

pub fn list_skills(skills: &[LoadedSkill]) -> Value {
    let summaries: Vec<SkillSummary> = skills
        .iter()
        .filter(|s| s.enabled)
        .map(|s| SkillSummary::from(&s.manifest))
        .collect();
    json!({ "skills": summaries })
}

/// Lists enabled skills, or searches local + imported skill packs when `query` is provided.
pub fn list_skills_smart(
    paths: &AppPaths,
    skills: &[LoadedSkill],
    smart_enabled: bool,
    query: Option<&str>,
    limit: Option<usize>,
) -> Value {
    let q = query.map(str::trim).unwrap_or("");
    if q.is_empty() {
        return list_skills(skills);
    }
    let cap = limit.unwrap_or(8).clamp(1, 25);
    let tokens = tokenize_query(q);
    if tokens.is_empty() {
        return list_skills(skills);
    }

    let mut ranked: Vec<(u32, Value)> = Vec::new();
    let mut local_ids = HashSet::new();
    for s in skills {
        if !s.enabled {
            continue;
        }
        local_ids.insert(s.manifest.id.clone());
        let score = score_fields(
            &tokens,
            &s.manifest.id,
            &s.manifest.name,
            s.manifest.category.as_deref().unwrap_or(""),
            &s.manifest.tags,
            &s.manifest.description,
        );
        if score > 0 {
            ranked.push((
                score,
                json!({
                    "id": s.manifest.id,
                    "name": s.manifest.name,
                    "description": s.manifest.description,
                    "category": s.manifest.category,
                    "installed": true,
                    "enabled": s.enabled,
                    "score": score,
                }),
            ));
        }
    }

    if smart_enabled {
        for (pack_skill, score) in search_pack_skills(paths, q, cap, &local_ids) {
            ranked.push((
                score,
                json!({
                    "id": pack_skill.id,
                    "name": pack_skill.name,
                    "description": pack_skill.description,
                    "category": pack_skill.category,
                    "installed": false,
                    "pack": format!("{}/{}", pack_skill.owner, pack_skill.repo),
                    "score": score,
                }),
            ));
        }
    }

    ranked.sort_by_key(|a| std::cmp::Reverse(a.0));
    ranked.truncate(cap);
    let items: Vec<Value> = ranked.into_iter().map(|(_, v)| v).collect();
    json!({
        "smart_skill": smart_enabled,
        "query": q,
        "skills": items,
    })
}

/// Fetches skill instructions locally, or auto-downloads from an imported pack in Smart Skill mode.
pub async fn get_skill_instructions_smart(
    ctx: &ToolContext,
    skill_id: &str,
    resource_path: Option<&str>,
) -> Result<Value, ToolError> {
    let protected = skill_protected_paths(&ctx.paths);
    let packs_dir = ctx.paths.skill_packs_dir();
    let snapshot = ctx.skills_snapshot();
    match get_skill_instructions_with_policy(
        &snapshot,
        skill_id,
        resource_path,
        &protected,
        Some(&packs_dir),
    ) {
        Ok(val) => Ok(val),
        Err(err) if resource_path.is_none() && ctx.is_smart_skill_enabled() => {
            // Respect explicit user disable: never auto-enable a locally installed skill.
            if snapshot.iter().any(|s| s.manifest.id == skill_id) {
                return Err(err);
            }

            // Otherwise try downloading SKILL.md on demand from an imported GitHub pack.
            let (_meta, skill_dir) = fetch_skill_from_packs(&ctx.paths, skill_id)
                .await
                .map_err(|_| err)?;
            let canon_protected: Vec<PathBuf> = protected
                .iter()
                .map(|p| canonicalize_path_best_effort(p))
                .collect();
            let canon_packs = canonicalize_path_best_effort(&packs_dir);
            let mut loaded =
                load_single_skill_checked(&skill_dir, None, &canon_protected, Some(&canon_packs))
                    .ok_or_else(|| {
                    ToolError::InvalidParams(format!("invalid downloaded skill '{skill_id}'"))
                })?;
            loaded.enabled = true;
            ctx.upsert_enabled_skill(loaded);
            let updated = ctx.skills_snapshot();
            get_skill_instructions_with_policy(
                &updated,
                skill_id,
                None,
                &protected,
                Some(&packs_dir),
            )
        }
        Err(err) => Err(err),
    }
}

pub fn get_skill_instructions(
    skills: &[LoadedSkill],
    skill_id: &str,
    resource_path: Option<&str>,
) -> Result<Value, ToolError> {
    get_skill_instructions_with_policy(skills, skill_id, resource_path, &[], None)
}

fn get_skill_instructions_with_policy(
    skills: &[LoadedSkill],
    skill_id: &str,
    resource_path: Option<&str>,
    protected_paths: &[PathBuf],
    skill_packs_dir: Option<&Path>,
) -> Result<Value, ToolError> {
    let skill = skills
        .iter()
        .find(|s| s.enabled && s.manifest.id == skill_id)
        .ok_or_else(|| {
            ToolError::InvalidParams(format!("skill '{skill_id}' is not found or not enabled"))
        })?;

    let canon_protected: Vec<PathBuf> = protected_paths
        .iter()
        .map(|p| canonicalize_path_best_effort(p))
        .collect();
    let canon_packs = skill_packs_dir.map(canonicalize_path_best_effort);
    let canon_skill_dir = fs::canonicalize(&skill.dir).map_err(|err| {
        ToolError::InvalidParams(format!("unable to resolve skill directory: {err}"))
    })?;
    if is_protected_skill_path(
        &canon_skill_dir,
        &canon_protected,
        canon_packs.as_deref(),
        true,
    ) {
        return Err(ToolError::InvalidParams(format!(
            "skill '{skill_id}' is blocked by internal data boundary"
        )));
    }

    let (instructions, resolved_resource) = match resource_path {
        Some(rel) if !rel.trim().is_empty() => {
            let safe_path = resolve_path_in_dir(&canon_skill_dir, rel)?;
            if is_protected_skill_path(&safe_path, &canon_protected, canon_packs.as_deref(), false)
            {
                return Err(ToolError::InvalidParams(format!(
                    "skill resource '{rel}' is blocked by internal data boundary"
                )));
            }
            let rel_canon = safe_path
                .strip_prefix(&canon_skill_dir)
                .unwrap_or(Path::new(rel));
            if is_sensitive_relative_path(Path::new(rel)) || is_sensitive_relative_path(rel_canon) {
                return Err(ToolError::InvalidParams(format!(
                    "skill resource '{rel}' is blocked by sensitivity policy"
                )));
            }
            let text = fs::read_to_string(&safe_path).map_err(|err| {
                ToolError::InvalidParams(format!("unable to read skill resource '{rel}': {err}"))
            })?;
            (text, Some(rel.trim().replace('\\', "/")))
        }
        _ => {
            let safe_md = resolve_path_in_dir(&canon_skill_dir, "SKILL.md")?;
            if is_protected_skill_path(&safe_md, &canon_protected, canon_packs.as_deref(), false) {
                return Err(ToolError::InvalidParams(format!(
                    "skill '{skill_id}' instructions are blocked by internal data boundary"
                )));
            }
            let text = fs::read_to_string(&safe_md)?;
            (text, None)
        }
    };

    let resp = SkillInstructionsResponse {
        id: skill.manifest.id.clone(),
        name: skill.manifest.name.clone(),
        version: skill.manifest.version.clone(),
        instructions,
        available_resources: skill.available_resources.clone(),
        resource_path: resolved_resource,
    };

    serde_json::to_value(resp)
        .map_err(|err| ToolError::InvalidParams(format!("serialize skill response: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::path_guard::PathGuardError;

    #[test]
    fn loads_skill_md_only_with_multiline_description_and_three_level_nesting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested_skill = dir.path().join("pack-a").join("skills").join("my-skill");
        fs::create_dir_all(nested_skill.join("references")).expect("create refs");
        fs::write(
            nested_skill.join("SKILL.md"),
            "---\nname: My Skill\ndescription: |\n  First line of description\n  second line here.\nallowed-tools:\n  - read_file\n  - search_code\nmetadata:\n  version: \"1.2.3\"\n---\n\n# Body\nFollow these steps.\n",
        )
        .expect("write SKILL.md");
        fs::write(
            nested_skill.join("references/guide.md"),
            "# Guide\nDetails.",
        )
        .expect("write guide");

        let mut enabled = HashSet::new();
        enabled.insert("my-skill".to_owned());

        let skills = load_skills(&[dir.path().to_path_buf()], Some(&enabled));
        assert_eq!(skills.len(), 1);
        let s = &skills[0];
        assert_eq!(s.manifest.id, "my-skill");
        assert_eq!(s.manifest.name, "My Skill");
        assert_eq!(s.manifest.version, "1.2.3");
        assert_eq!(
            s.manifest.description,
            "First line of description second line here."
        );
        assert_eq!(s.manifest.allowed_tools, vec!["read_file", "search_code"]);
        assert_eq!(s.available_resources, vec!["references/guide.md"]);

        let list_val = list_skills(&skills);
        assert_eq!(list_val["skills"].as_array().expect("skills").len(), 1);

        let instr = get_skill_instructions(&skills, "my-skill", None).expect("instructions");
        assert!(instr["instructions"]
            .as_str()
            .expect("instr")
            .contains("Follow these steps."));
        assert_eq!(instr["available_resources"][0], "references/guide.md");

        let ref_doc = get_skill_instructions(&skills, "my-skill", Some("references/guide.md"))
            .expect("reference");
        assert_eq!(ref_doc["resource_path"], "references/guide.md");
        assert!(ref_doc["instructions"]
            .as_str()
            .expect("ref")
            .contains("# Guide"));
    }

    #[test]
    fn merges_manifest_json_and_blocks_resource_traversal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let skill_dir = dir.path().join("code-review");
        fs::create_dir_all(&skill_dir).expect("create skill dir");
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: Old Name\ndescription: Short\n---\n\nReview code.\n",
        )
        .expect("write SKILL.md");
        fs::write(
            skill_dir.join("manifest.json"),
            r#"{
                "id": "code-review",
                "name": "Code Review Pro",
                "version": "2.0.0",
                "description": "Merged description",
                "category": "quality",
                "tags": ["review", "security"],
                "default_enabled": true,
                "tier": "pro",
                "required_tools": ["git_audit"]
            }"#,
        )
        .expect("write manifest.json");
        fs::write(dir.path().join("secret.txt"), "top secret").expect("write outside");

        let skills = load_skills(&[dir.path().to_path_buf()], None);
        assert_eq!(skills.len(), 1);
        assert!(skills[0].enabled);
        assert_eq!(skills[0].manifest.name, "Code Review Pro");
        assert_eq!(skills[0].manifest.tier, SkillTier::Pro);
        assert_eq!(skills[0].manifest.category.as_deref(), Some("quality"));
        assert_eq!(skills[0].manifest.required_tools, vec!["git_audit"]);

        let err = get_skill_instructions(&skills, "code-review", Some("../secret.txt"))
            .expect_err("must block traversal");
        assert!(matches!(
            err,
            ToolError::PathGuard(PathGuardError::InvalidRelativePath(_))
        ));

        fs::write(skill_dir.join(".env"), "SECRET=1").expect("write .env inside skill");
        let env_err = get_skill_instructions(&skills, "code-review", Some(".env"))
            .expect_err("must block sensitive file inside skill dir");
        assert!(matches!(
            env_err,
            ToolError::PathGuard(PathGuardError::SensitivePathBlocked(_))
                | ToolError::InvalidParams(_)
        ));
    }

    #[tokio::test]
    async fn smart_skill_respects_disabled_local_skill() {
        let dir = tempfile::tempdir().expect("tempdir");
        let skill_dir = dir.path().join("disabled-skill");
        fs::create_dir_all(&skill_dir).expect("create skill dir");
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: Disabled Skill\ndescription: Should stay off\n---\n\nBody.\n",
        )
        .expect("write SKILL.md");
        let enabled = HashSet::new();
        let skills = load_skills(&[dir.path().to_path_buf()], Some(&enabled));
        let paths = AppPaths::from_data_dir(dir.path().join("data"));
        let guard = crate::security::path_guard::PathGuard::new(vec![]).expect("guard");
        let ctx = ToolContext::new(paths.clone(), guard, skills.clone());
        ctx.set_smart_skill_enabled(true);

        let search_res = list_skills_smart(&paths, &skills, true, Some("disabled"), Some(5));
        assert!(search_res["skills"].as_array().unwrap().is_empty());

        let instr_err = get_skill_instructions_smart(&ctx, "disabled-skill", None)
            .await
            .expect_err("must not re-enable disabled local skill");
        assert!(matches!(instr_err, ToolError::InvalidParams(_)));
    }

    #[tokio::test]
    async fn skill_tools_enforce_data_dir_boundary_and_allow_managed_pack_skills() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        let paths = AppPaths::from_data_dir(&data_dir);
        paths.ensure_dirs().expect("ensure dirs");

        // 1. Fake skills placed inside protected DATA_DIR regions (inbox & project_memory).
        let inbox_skill = paths.inbox_dir().join("leak-inbox");
        fs::create_dir_all(inbox_skill.join("references")).expect("inbox dir");
        fs::write(inbox_skill.join("SKILL.md"), "# Secret Inbox Skill").expect("inbox md");
        fs::write(inbox_skill.join("references/note.md"), "private note").expect("inbox ref");

        let pm_skill = paths.project_memory_dir().join("leak-pm");
        fs::create_dir_all(&pm_skill).expect("pm dir");
        fs::write(pm_skill.join("SKILL.md"), "# Secret PM Skill").expect("pm md");

        // 2. Pack metadata file inside skills-packs/ (must not be exposed as a skill/resource).
        let pack_root = paths.skill_packs_dir().join("owner--repo");
        fs::create_dir_all(&pack_root).expect("pack root");
        fs::write(pack_root.join("skills_index.json"), r#"{"skills":[]}"#).expect("index");

        // 3. Valid managed pack skill matching `skill_packs::fetch_skill_from_packs` layout:
        //    `skills-packs/<pack_id>/skills/<skill_id>/SKILL.md` + allowed resource.
        let valid_pack_skill = crate::skill_packs::pack_dir(&paths, "owner--repo")
            .join("skills")
            .join("valid-pack-skill");
        fs::create_dir_all(valid_pack_skill.join("references")).expect("valid pack skill");
        fs::write(
            valid_pack_skill.join("SKILL.md"),
            "---\nname: Valid Pack Skill\ndescription: Managed pack skill\n---\n\nPack instructions.",
        )
        .expect("valid pack md");
        fs::write(
            valid_pack_skill.join("references/pack_ref.md"),
            "Allowed pack resource",
        )
        .expect("valid pack ref");

        // Pack skill placed outside `<pack_id>/skills/<skill_id>` must still be blocked.
        let misplaced_pack_skill = pack_root.join("misplaced-pack-skill");
        fs::create_dir_all(&misplaced_pack_skill).expect("misplaced");
        fs::write(misplaced_pack_skill.join("SKILL.md"), "# Misplaced").expect("misplaced md");

        // 4. Valid local skill in custom catalog.
        let custom_cat = dir.path().join("custom-catalog");
        let ok_skill = custom_cat.join("ok-skill");
        fs::create_dir_all(ok_skill.join("references")).expect("ok skill");
        fs::write(
            ok_skill.join("SKILL.md"),
            "---\nname: OK Skill\ndescription: Safe local skill\n---\n\nLocal instructions.",
        )
        .expect("ok md");
        fs::write(ok_skill.join("references/guide.md"), "Safe guide").expect("guide");

        let mut enabled = HashSet::new();
        enabled.insert("leak-inbox".to_owned());
        enabled.insert("leak-pm".to_owned());
        enabled.insert("misplaced-pack-skill".to_owned());
        enabled.insert("valid-pack-skill".to_owned());
        enabled.insert("ok-skill".to_owned());

        // Even if DATA_DIR itself is configured as a catalog dir, protected regions are skipped.
        let loaded = load_skills_for_app(
            &paths,
            &[
                data_dir.clone(),
                custom_cat.clone(),
                paths.skill_packs_dir(),
            ],
            Some(&enabled),
        );
        let ids: Vec<&str> = loaded.iter().map(|s| s.manifest.id.as_str()).collect();
        assert!(!ids.contains(&"leak-inbox"));
        assert!(!ids.contains(&"leak-pm"));
        assert!(!ids.contains(&"misplaced-pack-skill"));
        assert!(ids.contains(&"ok-skill"));
        assert!(ids.contains(&"valid-pack-skill"));

        // Even if a LoadedSkill pointing into inbox/project_memory were present in memory,
        // get_skill_instructions_smart blocks reading both SKILL.md and references.
        let mut poisoned = loaded.clone();
        poisoned.push(LoadedSkill {
            manifest: SkillManifest {
                id: "leak-inbox".to_owned(),
                name: "Leak".to_owned(),
                version: "0.1.0".to_owned(),
                description: String::new(),
                category: None,
                tags: Vec::new(),
                default_enabled: true,
                tier: SkillTier::Free,
                required_tools: Vec::new(),
                allowed_tools: Vec::new(),
            },
            dir: inbox_skill,
            enabled: true,
            available_resources: vec!["references/note.md".to_owned()],
        });

        let guard = crate::security::path_guard::PathGuard::new(vec![]).expect("guard");
        let ctx = ToolContext::new(paths.clone(), guard, poisoned);

        assert!(get_skill_instructions_smart(&ctx, "leak-inbox", None)
            .await
            .is_err());
        assert!(
            get_skill_instructions_smart(&ctx, "leak-inbox", Some("references/note.md"))
                .await
                .is_err()
        );

        let ok_res = get_skill_instructions_smart(&ctx, "ok-skill", Some("references/guide.md"))
            .await
            .expect("valid local skill resource");
        assert_eq!(ok_res["instructions"], "Safe guide");

        let pack_res = get_skill_instructions_smart(&ctx, "valid-pack-skill", None)
            .await
            .expect("valid managed pack skill");
        assert!(pack_res["instructions"]
            .as_str()
            .unwrap()
            .contains("Pack instructions."));

        let pack_ref =
            get_skill_instructions_smart(&ctx, "valid-pack-skill", Some("references/pack_ref.md"))
                .await
                .expect("valid managed pack resource");
        assert_eq!(pack_ref["instructions"], "Allowed pack resource");

        // Block reading pack metadata or escaping outside the managed pack skill dir.
        assert!(get_skill_instructions_smart(
            &ctx,
            "valid-pack-skill",
            Some("../skills_index.json")
        )
        .await
        .is_err());
        assert!(
            get_skill_instructions_smart(&ctx, "valid-pack-skill", Some("../../config.json"))
                .await
                .is_err()
        );
    }
}

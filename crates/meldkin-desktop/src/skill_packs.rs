//! GitHub Skill Pack importer, deduplicator, Smart Skill keyword search, and on-demand fetcher.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::paths::AppPaths;
use crate::security::atomic_io::write_file_atomic;

const MAX_INDEX_BYTES: usize = 16 * 1024 * 1024;
const MAX_SKILL_MD_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillPackEntry {
    pub id: String,
    pub repo_url: String,
    pub owner: String,
    pub repo: String,
    pub branch: String,
    pub skill_count: usize,
    pub deduped_count: usize,
    pub imported_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IndexedPackSkill {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub path: String,
    pub pack_id: String,
    pub owner: String,
    pub repo: String,
    pub branch: String,
}

#[derive(Debug, Deserialize)]
struct RawSkillsIndexItem {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    category: String,
    path: String,
}

#[derive(Debug, Deserialize)]
struct GithubTreeResponse {
    #[serde(default)]
    tree: Vec<GithubTreeEntry>,
}

#[derive(Debug, Deserialize)]
struct GithubTreeEntry {
    path: String,
    #[serde(rename = "type")]
    kind: String,
}

/// Parses `https://github.com/<owner>/<repo>` into `(owner, repo)` safely.
pub fn parse_github_repo_url(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://github.com/")
        .ok_or_else(|| "URL must start with https://github.com/".to_owned())?;
    let mut parts = rest.split('/');
    let owner = parts.next().unwrap_or("").trim();
    let repo_raw = parts.next().unwrap_or("").trim();
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);

    if owner.is_empty() || repo.is_empty() || !is_safe_slug(owner) || !is_safe_slug(repo) {
        return Err("invalid GitHub repository owner or name".to_owned());
    }
    Ok((owner.to_owned(), repo.to_owned()))
}

fn is_safe_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_safe_repo_rel_path(path: &str) -> bool {
    let trimmed = path.trim().trim_matches('/');
    !trimmed.is_empty()
        && trimmed.len() <= 240
        && !trimmed.starts_with('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn pack_id_for(owner: &str, repo: &str) -> String {
    format!("{owner}--{repo}")
}

pub fn pack_dir(paths: &AppPaths, pack_id: &str) -> PathBuf {
    paths.skill_packs_dir().join(pack_id)
}

fn pack_index_path(paths: &AppPaths, pack_id: &str) -> PathBuf {
    pack_dir(paths, pack_id).join("index.json")
}

/// Lists all imported GitHub skill packs from `skill_packs.json`.
pub fn list_packs(paths: &AppPaths) -> Vec<SkillPackEntry> {
    let path = paths.skill_packs_manifest_path();
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_packs(paths: &AppPaths, packs: &[SkillPackEntry]) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(packs)
        .map_err(|err| format!("failed to serialize skill_packs.json: {err}"))?;
    write_file_atomic(&paths.skill_packs_manifest_path(), &bytes)
        .map_err(|err| format!("failed to write skill_packs.json: {err}"))
}

/// Removes an imported pack and its cached index/skills directory.
pub fn remove_pack(paths: &AppPaths, pack_id: &str) -> Result<bool, String> {
    if !is_safe_slug(pack_id) {
        return Err("invalid pack_id".to_owned());
    }
    let mut packs = list_packs(paths);
    let before = packs.len();
    packs.retain(|p| p.id != pack_id);
    if packs.len() == before {
        return Ok(false);
    }
    save_packs(paths, &packs)?;
    let dir = pack_dir(paths, pack_id);
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|err| format!("failed to delete pack dir: {err}"))?;
    }
    Ok(true)
}

/// Streams an HTTP response body into memory while enforcing `max_bytes` during download.
pub(crate) async fn read_response_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(format!("{label} exceeds {max_bytes} byte safety limit"));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| format!("failed reading {label}: {err}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("{label} exceeds {max_bytes} byte safety limit"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("meldkin-desktop/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| format!("failed to build HTTP client: {err}"))
}

/// Imports a GitHub skill repository's lightweight index, deduplicating against local and other packs.
pub async fn import_github_pack(
    paths: &AppPaths,
    repo_url: &str,
    existing_local_ids: &HashSet<String>,
) -> Result<SkillPackEntry, String> {
    let (owner, repo) = parse_github_repo_url(repo_url)?;
    let pack_id = pack_id_for(&owner, &repo);
    let client = build_http_client()?;

    let (branch, raw_items) = fetch_pack_index_items(&client, &owner, &repo).await?;

    let mut seen_ids: HashSet<String> = existing_local_ids.clone();
    for other_pack in list_packs(paths) {
        if other_pack.id == pack_id {
            continue;
        }
        for item in load_pack_index(paths, &other_pack.id) {
            seen_ids.insert(item.id);
        }
    }

    let mut indexed = Vec::new();
    let mut deduped_count = 0_usize;
    for item in raw_items {
        let id = item.id.trim().to_owned();
        if !is_safe_slug(&id) || !is_safe_repo_rel_path(&item.path) {
            continue;
        }
        if !seen_ids.insert(id.clone()) {
            deduped_count += 1;
            continue;
        }
        indexed.push(IndexedPackSkill {
            name: if item.name.trim().is_empty() {
                id.clone()
            } else {
                item.name.trim().to_owned()
            },
            description: item.description.trim().to_owned(),
            category: if item.category.trim().is_empty() {
                "community".to_owned()
            } else {
                item.category.trim().to_owned()
            },
            path: item.path.trim().trim_matches('/').to_owned(),
            id,
            pack_id: pack_id.clone(),
            owner: owner.clone(),
            repo: repo.clone(),
            branch: branch.clone(),
        });
    }

    let idx_dir = pack_dir(paths, &pack_id);
    fs::create_dir_all(&idx_dir).map_err(|err| format!("failed to create pack dir: {err}"))?;
    let idx_bytes = serde_json::to_vec(&indexed)
        .map_err(|err| format!("failed to serialize pack index: {err}"))?;
    write_file_atomic(&pack_index_path(paths, &pack_id), &idx_bytes)
        .map_err(|err| format!("failed to write pack index: {err}"))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let entry = SkillPackEntry {
        id: pack_id.clone(),
        repo_url: format!("https://github.com/{owner}/{repo}"),
        owner,
        repo,
        branch,
        skill_count: indexed.len(),
        deduped_count,
        imported_at_ms: now_ms,
    };

    let mut packs = list_packs(paths);
    packs.retain(|p| p.id != pack_id);
    packs.push(entry.clone());
    save_packs(paths, &packs)?;
    Ok(entry)
}

async fn fetch_pack_index_items(
    client: &reqwest::Client,
    owner: &str,
    repo: &str,
) -> Result<(String, Vec<RawSkillsIndexItem>), String> {
    for branch in ["main", "master"] {
        let idx_url =
            format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}/skills_index.json");
        if let Ok(resp) = client.get(&idx_url).send().await {
            if resp.status().is_success() {
                if let Ok(bytes) =
                    read_response_bounded(resp, MAX_INDEX_BYTES, "skills_index.json").await
                {
                    if let Ok(items) = serde_json::from_slice::<Vec<RawSkillsIndexItem>>(&bytes) {
                        return Ok((branch.to_owned(), items));
                    }
                }
            }
        }
    }

    for branch in ["main", "master"] {
        let tree_url =
            format!("https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1");
        if let Ok(resp) = client
            .get(&tree_url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(tree) = resp.json::<GithubTreeResponse>().await {
                    let mut items = Vec::new();
                    for node in tree.tree {
                        if node.kind == "blob" && node.path.ends_with("/SKILL.md") {
                            let dir_path = node
                                .path
                                .strip_suffix("/SKILL.md")
                                .unwrap_or(&node.path)
                                .trim_matches('/');
                            let id = dir_path.rsplit('/').next().unwrap_or("skill").to_owned();
                            items.push(RawSkillsIndexItem {
                                id: id.clone(),
                                name: id,
                                description: String::new(),
                                category: "community".to_owned(),
                                path: dir_path.to_owned(),
                            });
                        }
                    }
                    if !items.is_empty() {
                        return Ok((branch.to_owned(), items));
                    }
                }
            }
        }
    }

    Err(format!(
        "no skills_index.json or SKILL.md entries found in https://github.com/{owner}/{repo}"
    ))
}

fn load_pack_index(paths: &AppPaths, pack_id: &str) -> Vec<IndexedPackSkill> {
    let Ok(raw) = fs::read_to_string(pack_index_path(paths, pack_id)) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Counts total indexed skills across all imported packs.
pub fn total_indexed_skills(paths: &AppPaths) -> usize {
    list_packs(paths).iter().map(|p| p.skill_count).sum()
}

/// Returns all indexed skills across all imported packs.
pub fn list_all_indexed_skills(paths: &AppPaths) -> Vec<IndexedPackSkill> {
    let mut out = Vec::new();
    for pack in list_packs(paths) {
        out.extend(load_pack_index(paths, &pack.id));
    }
    out
}

/// Scores and returns top matching indexed skills from imported packs for `query`.
pub fn search_pack_skills(
    paths: &AppPaths,
    query: &str,
    limit: usize,
    exclude_ids: &HashSet<String>,
) -> Vec<(IndexedPackSkill, u32)> {
    let tokens = tokenize_query(query);
    if tokens.is_empty() || limit == 0 {
        return Vec::new();
    }

    let mut matches = Vec::new();
    for pack in list_packs(paths) {
        for skill in load_pack_index(paths, &pack.id) {
            if exclude_ids.contains(&skill.id) {
                continue;
            }
            let score = score_fields(
                &tokens,
                &skill.id,
                &skill.name,
                &skill.category,
                &[],
                &skill.description,
            );
            if score > 0 {
                matches.push((skill, score));
            }
        }
    }

    matches.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
    matches.truncate(limit);
    matches
}

/// Scores keyword relevance across skill metadata fields.
pub fn score_fields(
    tokens: &[String],
    id: &str,
    name: &str,
    category: &str,
    tags: &[String],
    description: &str,
) -> u32 {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    let cat_l = category.to_ascii_lowercase();
    let desc_l = description.to_ascii_lowercase();
    let tags_l: Vec<String> = tags.iter().map(|t| t.to_ascii_lowercase()).collect();

    let mut score = 0_u32;
    for tok in tokens {
        if id_l == *tok {
            score += 20;
        } else if id_l.contains(tok.as_str()) {
            score += 10;
        }
        if name_l.contains(tok.as_str()) {
            score += 8;
        }
        if cat_l.contains(tok.as_str()) {
            score += 6;
        }
        if tags_l.iter().any(|t| t.contains(tok.as_str())) {
            score += 6;
        }
        if desc_l.contains(tok.as_str()) {
            score += 3;
        }
    }
    score
}

/// Extracts normalized search tokens from a natural-language query.
pub fn tokenize_query(query: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in query.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_') {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.len() >= 2 && seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

/// Finds `skill_id` in imported packs and downloads its `SKILL.md` atomically on demand.
pub async fn fetch_skill_from_packs(
    paths: &AppPaths,
    skill_id: &str,
) -> Result<(IndexedPackSkill, PathBuf), String> {
    if !is_safe_slug(skill_id) {
        return Err("invalid skill_id".to_owned());
    }

    let mut found: Option<IndexedPackSkill> = None;
    for pack in list_packs(paths) {
        if let Some(item) = load_pack_index(paths, &pack.id)
            .into_iter()
            .find(|s| s.id == skill_id)
        {
            found = Some(item);
            break;
        }
    }
    let skill = found.ok_or_else(|| format!("skill '{skill_id}' not found in imported packs"))?;
    if !is_safe_repo_rel_path(&skill.path) {
        return Err("unsafe skill path in pack index".to_owned());
    }

    let url = format!(
        "https://raw.githubusercontent.com/{}/{}/{}/{}/SKILL.md",
        skill.owner, skill.repo, skill.branch, skill.path
    );
    let client = build_http_client()?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|err| format!("failed to download SKILL.md: {err}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub raw returned HTTP {}", resp.status()));
    }
    let bytes = read_response_bounded(resp, MAX_SKILL_MD_BYTES, "SKILL.md").await?;
    let _ = std::str::from_utf8(&bytes)
        .map_err(|_| "downloaded SKILL.md is not valid UTF-8".to_owned())?;

    let dest_dir = pack_dir(paths, &skill.pack_id)
        .join("skills")
        .join(&skill.id);
    fs::create_dir_all(&dest_dir)
        .map_err(|err| format!("failed to create local skill dir: {err}"))?;
    write_file_atomic(&dest_dir.join("SKILL.md"), &bytes)
        .map_err(|err| format!("failed to save SKILL.md: {err}"))?;

    let mut by_pack: HashMap<String, Vec<IndexedPackSkill>> = HashMap::new();
    let _ = &mut by_pack;
    Ok((skill, dest_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_github_repo_url_validates_owner_and_repo() {
        assert_eq!(
            parse_github_repo_url("https://github.com/sickn33/agentic-awesome-skills/"),
            Ok(("sickn33".to_owned(), "agentic-awesome-skills".to_owned()))
        );
        assert_eq!(
            parse_github_repo_url("https://github.com/org/repo.git"),
            Ok(("org".to_owned(), "repo".to_owned()))
        );
        assert!(parse_github_repo_url("http://github.com/org/repo").is_err());
        assert!(parse_github_repo_url("https://evil.com/org/repo").is_err());
        assert!(parse_github_repo_url("https://github.com/../repo").is_err());
    }

    #[test]
    fn search_pack_skills_ranks_and_deduplicates() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path());
        paths.ensure_dirs().expect("dirs");

        let pack_id = "sickn33--agentic-awesome-skills";
        fs::create_dir_all(pack_dir(&paths, pack_id)).expect("pack dir");
        let items = vec![
            IndexedPackSkill {
                id: "docker-expert".to_owned(),
                name: "Docker Expert".to_owned(),
                description: "Containerize Rust and Node apps with Docker Compose".to_owned(),
                category: "devops".to_owned(),
                path: "skills/docker-expert".to_owned(),
                pack_id: pack_id.to_owned(),
                owner: "sickn33".to_owned(),
                repo: "agentic-awesome-skills".to_owned(),
                branch: "main".to_owned(),
            },
            IndexedPackSkill {
                id: "sql-tuning".to_owned(),
                name: "SQL Tuning".to_owned(),
                description: "Optimize Postgres queries".to_owned(),
                category: "database".to_owned(),
                path: "skills/sql-tuning".to_owned(),
                pack_id: pack_id.to_owned(),
                owner: "sickn33".to_owned(),
                repo: "agentic-awesome-skills".to_owned(),
                branch: "main".to_owned(),
            },
        ];
        write_file_atomic(
            &pack_index_path(&paths, pack_id),
            &serde_json::to_vec(&items).expect("json"),
        )
        .expect("write idx");
        save_packs(
            &paths,
            &[SkillPackEntry {
                id: pack_id.to_owned(),
                repo_url: "https://github.com/sickn33/agentic-awesome-skills".to_owned(),
                owner: "sickn33".to_owned(),
                repo: "agentic-awesome-skills".to_owned(),
                branch: "main".to_owned(),
                skill_count: 2,
                deduped_count: 0,
                imported_at_ms: 1,
            }],
        )
        .expect("save packs");

        let exclude = HashSet::new();
        let hits = search_pack_skills(&paths, "docker container", 5, &exclude);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.id, "docker-expert");

        let exclude_docker = HashSet::from(["docker-expert".to_owned()]);
        let hits2 = search_pack_skills(&paths, "docker container", 5, &exclude_docker);
        assert!(hits2.is_empty());
    }
}

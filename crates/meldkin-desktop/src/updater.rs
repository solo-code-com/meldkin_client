//! Self-updater checking GitHub Releases and verifying `SHA256SUMS.txt` before applying updates.

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::security::atomic_io::write_file_atomic;
use crate::skill_packs::read_response_bounded;

pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/solo-code-com/meldkin_client/releases/latest";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_SHA256SUMS_BYTES: usize = 64 * 1024;
const MAX_SIGNATURE_BYTES: usize = 4096;
const MAX_INSTALLER_BYTES: usize = 150 * 1024 * 1024;
const UPDATE_MANIFEST_PUBLIC_KEY_B64: &str = "GxvYdop5YbF5wLwbh5x3N0dqJBHbTSy2p0jQC6wOIMA=";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateApplyStatus {
    InstallerLaunched,
    ManualDownloadReady,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub asset_name: Option<String>,
    pub download_url: Option<String>,
    pub sha256_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersion {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<(String, u64)>,
}

fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let (core, pre_part) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let mut nums = core.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = nums.next()?.parse::<u64>().ok()?;
    let patch = nums.next()?.parse::<u64>().ok()?;
    if nums.next().is_some() {
        return None;
    }

    let pre = if let Some(p) = pre_part {
        if let Some((label, num_str)) = p.split_once('.') {
            let num = num_str.parse::<u64>().ok()?;
            Some((label.to_ascii_lowercase(), num))
        } else {
            Some((p.to_ascii_lowercase(), 0))
        }
    } else {
        None
    };

    Some(ParsedVersion {
        major,
        minor,
        patch,
        pre,
    })
}

/// Returns `true` when `latest` is strictly newer than `current` under SemVer rules.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_version(current), parse_version(latest)) else {
        return false;
    };
    match (lat.major, lat.minor, lat.patch).cmp(&(cur.major, cur.minor, cur.patch)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (&cur.pre, &lat.pre) {
            (Some(_), None) => true,
            (None, _) => false,
            (Some(c), Some(l)) => l > c,
        },
    }
}

fn is_allowed_github_url(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    matches!(
        host,
        "github.com"
            | "api.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
    )
}

fn is_safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn select_platform_asset(assets: &[GithubAsset]) -> Option<&GithubAsset> {
    if cfg!(target_os = "windows") {
        assets
            .iter()
            .find(|a| a.name.ends_with("_x64-setup.exe"))
            .or_else(|| assets.iter().find(|a| a.name.ends_with(".msi")))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.ends_with("-x86_64-pc-windows-msvc.zip"))
            })
    } else if cfg!(target_os = "linux") {
        assets
            .iter()
            .find(|a| a.name.ends_with(".AppImage") && !a.name.starts_with("linuxdeploy"))
            .or_else(|| assets.iter().find(|a| a.name.ends_with(".deb")))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.ends_with("-x86_64-unknown-linux-gnu.tar.gz"))
            })
    } else {
        None
    }
}

fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(format!("meldkin-desktop/{CURRENT_VERSION}"))
        .build()
        .map_err(|err| format!("failed to build HTTP client: {err}"))
}

/// Checks GitHub Releases for a newer version of `meldkin_client`.
pub async fn check_for_update() -> Result<UpdateInfo, String> {
    let client = build_http_client()?;
    let resp = client
        .get(RELEASES_API_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|err| format!("failed to query GitHub Releases: {err}"))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub Releases returned HTTP {}", resp.status()));
    }

    let release: GithubRelease = resp
        .json()
        .await
        .map_err(|err| format!("invalid GitHub release JSON: {err}"))?;

    let update_available = !release.draft && is_newer_version(CURRENT_VERSION, &release.tag_name);
    let selected = select_platform_asset(&release.assets);
    let sha_asset = release.assets.iter().find(|a| a.name == "SHA256SUMS.txt");

    Ok(UpdateInfo {
        current_version: CURRENT_VERSION.to_owned(),
        latest_version: release.tag_name,
        update_available,
        release_url: release.html_url,
        asset_name: selected.map(|a| a.name.clone()),
        download_url: selected.map(|a| a.browser_download_url.clone()),
        sha256_url: sha_asset.map(|a| a.browser_download_url.clone()),
    })
}

/// Parses a `SHA256SUMS.txt` file and returns the 64-char hex digest for `target_name`.
pub fn parse_sha256_for_asset(sums_text: &str, target_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let clean_name = raw_name.trim_start_matches('*');
        if clean_name == target_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Verifies `manifest` bytes against a base64-encoded Ed25519 `signature_b64` using the embedded public key.
pub fn verify_update_manifest_signature(manifest: &[u8], signature_b64: &str) -> bool {
    let Ok(pubkey_bytes) = STANDARD.decode(UPDATE_MANIFEST_PUBLIC_KEY_B64) else {
        return false;
    };
    let Ok(sig_bytes) = STANDARD.decode(signature_b64.trim()) else {
        return false;
    };
    if pubkey_bytes.len() != 32 || sig_bytes.len() != 64 {
        return false;
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pubkey_bytes)
        .verify(manifest, &sig_bytes)
        .is_ok()
}

/// Verifies `bytes` against `expected_hex` in constant time.
pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hasher.finalize();
    let mut actual_hex = String::with_capacity(64);
    for b in actual {
        use std::fmt::Write;
        let _ = write!(actual_hex, "{b:02x}");
    }
    let exp = expected_hex.trim().to_ascii_lowercase();
    actual_hex.len() == exp.len() && bool::from(actual_hex.as_bytes().ct_eq(exp.as_bytes()))
}

/// Downloads the latest installer, verifies it against `SHA256SUMS.txt`, writes it atomically,
/// and launches it when an interactive/native installer is available.
pub async fn download_and_launch_update() -> Result<(UpdateInfo, PathBuf, UpdateApplyStatus), String>
{
    let info = check_for_update().await?;
    if !info.update_available {
        return Err("already on the latest version".to_owned());
    }
    let asset_name = info
        .asset_name
        .as_deref()
        .filter(|n| is_safe_asset_name(n))
        .ok_or_else(|| "no supported installer asset found for this OS".to_owned())?;
    let download_url = info
        .download_url
        .as_deref()
        .filter(|u| is_allowed_github_url(u))
        .ok_or_else(|| "untrusted or missing download URL".to_owned())?;
    let sha_url = info
        .sha256_url
        .as_deref()
        .filter(|u| is_allowed_github_url(u))
        .ok_or_else(|| "missing SHA256SUMS.txt asset in release".to_owned())?;

    let client = build_http_client()?;
    let sums_resp = client
        .get(sha_url)
        .send()
        .await
        .map_err(|err| format!("failed to download SHA256SUMS.txt: {err}"))?;
    if !sums_resp.status().is_success() {
        return Err(format!(
            "SHA256SUMS.txt download returned HTTP {}",
            sums_resp.status()
        ));
    }
    let sums_bytes =
        read_response_bounded(sums_resp, MAX_SHA256SUMS_BYTES, "SHA256SUMS.txt").await?;

    let sig_url = format!("{sha_url}.sig");
    if !is_allowed_github_url(&sig_url) {
        return Err("missing SHA256SUMS.txt.sig asset in release".to_owned());
    }
    let sig_resp = client
        .get(&sig_url)
        .send()
        .await
        .map_err(|err| format!("failed to download SHA256SUMS.txt.sig: {err}"))?;
    if !sig_resp.status().is_success() {
        return Err(format!(
            "SHA256SUMS.txt.sig download returned HTTP {}",
            sig_resp.status()
        ));
    }
    let sig_bytes =
        read_response_bounded(sig_resp, MAX_SIGNATURE_BYTES, "SHA256SUMS.txt.sig").await?;
    let sig_text = String::from_utf8(sig_bytes)
        .map_err(|_| "SHA256SUMS.txt.sig is not valid UTF-8".to_owned())?;
    if !verify_update_manifest_signature(&sums_bytes, sig_text.trim()) {
        return Err("update manifest signature verification failed".to_owned());
    }

    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8".to_owned())?;
    let expected_hash = parse_sha256_for_asset(&sums_text, asset_name)
        .ok_or_else(|| format!("SHA-256 entry not found for {asset_name}"))?;

    let bin_resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|err| format!("failed to download {asset_name}: {err}"))?;
    if !bin_resp.status().is_success() {
        return Err(format!(
            "installer download returned HTTP {}",
            bin_resp.status()
        ));
    }
    let bin_bytes = read_response_bounded(bin_resp, MAX_INSTALLER_BYTES, asset_name).await?;

    if !verify_sha256_bytes(&bin_bytes, &expected_hash) {
        return Err(format!("SHA-256 checksum mismatch for {asset_name}"));
    }

    let update_dir = std::env::temp_dir().join("meldkin-update");
    std::fs::create_dir_all(&update_dir)
        .map_err(|err| format!("failed to create temp update dir: {err}"))?;
    let dest = update_dir.join(asset_name);
    write_file_atomic(&dest, &bin_bytes)
        .map_err(|err| format!("failed to write update file: {err}"))?;

    let status = launch_downloaded_update(&dest)?;
    Ok((info, dest, status))
}

fn launch_downloaded_update(path: &Path) -> Result<UpdateApplyStatus, String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    #[cfg(target_os = "windows")]
    {
        if name.ends_with(".exe") {
            std::process::Command::new(path)
                .spawn()
                .map_err(|err| format!("failed to launch installer: {err}"))?;
            return Ok(UpdateApplyStatus::InstallerLaunched);
        }
        if name.ends_with(".msi") {
            std::process::Command::new("msiexec.exe")
                .arg("/i")
                .arg(path)
                .spawn()
                .map_err(|err| format!("failed to launch MSI installer: {err}"))?;
            return Ok(UpdateApplyStatus::InstallerLaunched);
        }
        std::process::Command::new("explorer.exe")
            .arg(path.parent().unwrap_or(path))
            .spawn()
            .map_err(|err| format!("failed to open update folder: {err}"))?;
        Ok(UpdateApplyStatus::ManualDownloadReady)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = name;
        let _ = path;
        Ok(UpdateApplyStatus::ManualDownloadReady)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_stable_and_beta_tags() {
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.0-beta.11", "v0.1.0"));
        assert!(is_newer_version("0.1.0-beta.9", "v0.1.0-beta.11"));
        assert!(!is_newer_version("0.1.0", "v0.1.0-beta.11"));
        assert!(!is_newer_version("0.1.1", "v0.1.1"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
    }

    #[test]
    fn sha256_parsing_and_verification_work() {
        let payload = b"meldkin-installer-bytes";
        let expected = "712f2f1e1f6f1b8e841f7c6b9a5f42f8c7a3e67c54e5d3a3a4a8b099b6a4f3a1";
        assert!(!verify_sha256_bytes(payload, expected));

        let mut hasher = Sha256::new();
        hasher.update(payload);
        let mut real_hex = String::new();
        for b in hasher.finalize() {
            use std::fmt::Write;
            let _ = write!(real_hex, "{b:02x}");
        }
        assert!(verify_sha256_bytes(payload, &real_hex));

        let sums = format!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.zip\n{real_hex}  Meldkin_0.1.1_x64-setup.exe\n"
        );
        assert_eq!(
            parse_sha256_for_asset(&sums, "Meldkin_0.1.1_x64-setup.exe"),
            Some(real_hex)
        );
        assert_eq!(parse_sha256_for_asset(&sums, "missing.exe"), None);
    }

    #[test]
    fn github_url_and_asset_name_guards_block_unsafe_inputs() {
        assert!(is_allowed_github_url(
            "https://github.com/solo-code-com/meldkin_client/releases/download/v0.1.1/Meldkin.exe"
        ));
        assert!(is_allowed_github_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        assert!(!is_allowed_github_url("http://github.com/evil.exe"));
        assert!(!is_allowed_github_url(
            "https://evil.example.com/Meldkin.exe"
        ));

        assert!(is_safe_asset_name("Meldkin_0.1.1_x64-setup.exe"));
        assert!(!is_safe_asset_name("../Meldkin.exe"));
        assert!(!is_safe_asset_name("sub/Meldkin.exe"));
    }

    #[test]
    fn update_manifest_signature_accepts_valid_and_rejects_tampered() {
        let valid_msg = b"Meldkin update manifest signature test v1";
        let valid_sig =
            "PxvSLC78vTimsoEWWVJ2G+3+VoTRncYZZF9AGeiUKByVwEXCxhOP6sMsXg3IqJIKpHFcIY1Yujet+05v/I+qAA==";
        assert!(verify_update_manifest_signature(valid_msg, valid_sig));

        let mut tampered_msg = valid_msg.to_vec();
        tampered_msg.push(b'!');
        assert!(!verify_update_manifest_signature(&tampered_msg, valid_sig));

        assert!(!verify_update_manifest_signature(valid_msg, "AAAA"));
        assert!(!verify_update_manifest_signature(
            valid_msg,
            "not-valid-base64!!!"
        ));
    }
}

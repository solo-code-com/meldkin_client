//! Meldkin Desktop Client library: paths, security primitives, and MCP tool execution.

pub mod config;
pub mod dashboard;
pub mod paths;
pub mod project_memory;
pub mod relay_client;
pub mod security;
pub mod skill_packs;
pub mod tools;
#[cfg(target_os = "windows")]
pub mod tray;
pub mod updater;

/// Opens an `http://` or `https://` URL in the user's default OS browser.
///
/// Returns `true` if the launcher process spawned successfully.
pub fn open_url_in_browser(url: &str) -> bool {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        tracing::warn!("refusing to open non-HTTP URL in browser");
        return false;
    }

    #[cfg(target_os = "windows")]
    let res = std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();

    #[cfg(target_os = "macos")]
    let res = std::process::Command::new("open").arg(url).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let res = std::process::Command::new("xdg-open").arg(url).spawn();

    match res {
        Ok(_) => true,
        Err(err) => {
            tracing::warn!(error = %err, "failed to open URL in default browser");
            false
        }
    }
}

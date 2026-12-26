#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Entrypoint for the Meldkin Desktop Client (`meldkin-desktop`).

use std::sync::Arc;

use meldkin_desktop::config::StateStore;
use meldkin_desktop::dashboard::server::{
    resolve_dashboard_port, serve as serve_dashboard, DashboardState,
};
use meldkin_desktop::paths::AppPaths;
use meldkin_desktop::relay_client::{run as run_relay_client, KillSwitch, RelayConnectionState};
use meldkin_desktop::tools::ToolDispatcher;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let paths = match AppPaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            tracing::error!(error = %err, "failed to resolve Meldkin data directory");
            std::process::exit(1);
        }
    };

    let store = match StateStore::load_or_init(paths) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize local state store");
            std::process::exit(1);
        }
    };

    let dispatcher = ToolDispatcher::new(store.tool_context());
    let kill_switch = KillSwitch::new(false);
    let (state_tx, state_rx) = watch::channel(RelayConnectionState::Unconfigured);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let port = resolve_dashboard_port();
    let dashboard_state =
        DashboardState::new(Arc::clone(&store), kill_switch.clone(), state_rx, port)
            .with_shutdown_tx(shutdown_tx.clone());

    println!("Meldkin Desktop Dashboard: http://127.0.0.1:{port}");
    tracing::info!(
        data_dir = %store.paths().data_dir().display(),
        dashboard_url = %format!("http://127.0.0.1:{port}"),
        "starting meldkin-desktop"
    );

    let relay_handle = tokio::spawn(run_relay_client(
        Arc::clone(&store),
        dispatcher,
        kill_switch.clone(),
        state_tx,
        shutdown_rx.clone(),
    ));

    #[cfg(target_os = "windows")]
    let tray_handle = if !tray_disabled() {
        Some(meldkin_desktop::tray::spawn_tray_thread(
            port,
            kill_switch,
            shutdown_tx.clone(),
            shutdown_rx.clone(),
        ))
    } else {
        None
    };

    let mut dashboard_handle = tokio::spawn(serve_dashboard(dashboard_state, shutdown_rx.clone()));
    let mut dashboard_finished = false;

    if !browser_auto_open_disabled() {
        let mut browser_shutdown = shutdown_tx.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {
                    if !*browser_shutdown.borrow() {
                        let url = format!("http://127.0.0.1:{port}");
                        let _ = tokio::task::spawn_blocking(move || open_url_in_browser(&url)).await;
                    }
                }
                _ = browser_shutdown.changed() => {}
            }
        });
    }

    let mut shutdown_wait = shutdown_rx;
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            if let Err(err) = res {
                tracing::warn!(error = %err, "ctrl_c listener error");
            }
            tracing::info!("shutdown signal received; stopping meldkin-desktop");
        }
        _ = async {
            while !*shutdown_wait.borrow() {
                if shutdown_wait.changed().await.is_err() {
                    break;
                }
            }
        } => {
            tracing::info!("tray quit requested; stopping meldkin-desktop");
        }
        res = &mut dashboard_handle => {
            dashboard_finished = true;
            match res {
                Ok(Err(err)) => tracing::error!(error = %err, "dashboard server exited with error"),
                Err(err) => tracing::error!(error = %err, "dashboard task panicked"),
                Ok(Ok(())) => {}
            }
        }
    }

    let _ = shutdown_tx.send(true);
    let _ = relay_handle.await;
    if !dashboard_finished {
        let _ = dashboard_handle.await;
    }
    #[cfg(target_os = "windows")]
    if let Some(handle) = tray_handle {
        let _ = handle.join();
    }
}

#[cfg(target_os = "windows")]
fn tray_disabled() -> bool {
    std::env::var("MELDKIN_NO_TRAY")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn browser_auto_open_disabled() -> bool {
    std::env::var("MELDKIN_NO_BROWSER")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let res = std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();

    #[cfg(target_os = "macos")]
    let res = std::process::Command::new("open").arg(url).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let res = std::process::Command::new("xdg-open").arg(url).spawn();

    if let Err(err) = res {
        tracing::warn!(error = %err, "failed to open dashboard URL in default browser");
    }
}

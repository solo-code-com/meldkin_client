#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Tauri v2 desktop application shell for Meldkin (`meldkin-tauri`).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use meldkin_desktop::config::StateStore;
use meldkin_desktop::dashboard::server::{
    resolve_dashboard_port, serve_with_listener, DashboardState,
};
use meldkin_desktop::paths::AppPaths;
use meldkin_desktop::relay_client::{run as run_relay_client, KillSwitch, RelayConnectionState};
use meldkin_desktop::tools::ToolDispatcher;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

fn main() {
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

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = match tauri::async_runtime::block_on(TcpListener::bind(addr)) {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(error = %err, %addr, "failed to bind local dashboard listener");
            std::process::exit(1);
        }
    };

    let dashboard_url: tauri::Url = format!("http://127.0.0.1:{port}")
        .parse()
        .expect("valid loopback URL");

    let store_bg = Arc::clone(&store);
    let kill_bg = kill_switch.clone();
    let shutdown_bg = shutdown_rx.clone();

    tauri::Builder::default()
        .setup(move |app| {
            tauri::async_runtime::spawn(run_relay_client(
                store_bg,
                dispatcher,
                kill_bg,
                state_tx,
                shutdown_bg.clone(),
            ));
            tauri::async_runtime::spawn(async move {
                if let Err(err) = serve_with_listener(listener, dashboard_state, shutdown_bg).await
                {
                    tracing::error!(error = %err, "dashboard server exited with error");
                }
            });

            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(dashboard_url))
                .title("Meldkin")
                .inner_size(1200.0, 800.0)
                .min_inner_size(900.0, 620.0)
                .resizable(true)
                .build()?;

            let open_item = MenuItem::with_id(app, "open", "Open Dashboard", true, None::<&str>)?;
            let toggle_item = MenuItem::with_id(
                app,
                "toggle",
                "Pause Relay (Kill Switch)",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Meldkin", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &toggle_item,
                    &PredefinedMenuItem::separator(app)?,
                    &quit_item,
                ],
            )?;

            let toggle_for_menu = toggle_item.clone();
            let kill_for_menu = kill_switch.clone();
            let shutdown_for_menu = shutdown_tx.clone();

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Meldkin — Local MCP Agent")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "toggle" => {
                        let next = !kill_for_menu.is_killed();
                        kill_for_menu.set_killed(next);
                        let _ = toggle_for_menu.set_text(if next {
                            "Resume Relay"
                        } else {
                            "Pause Relay (Kill Switch)"
                        });
                    }
                    "quit" => {
                        let _ = shutdown_for_menu.send(true);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running Meldkin Tauri application");
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

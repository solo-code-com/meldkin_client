//! Windows System Tray icon and menu (`Open Dashboard`, `Pause/Resume Relay`, `Quit`).

use std::time::Duration;

use tokio::sync::watch;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
};

use crate::relay_client::KillSwitch;

const ICON_SIZE: u32 = 32;

/// Spawns a dedicated Win32 message-pump thread hosting the Meldkin tray icon.
pub fn spawn_tray_thread(
    port: u16,
    kill_switch: KillSwitch,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let rgba = build_tray_rgba_icon();
        let icon = match Icon::from_rgba(rgba, ICON_SIZE, ICON_SIZE) {
            Ok(ic) => ic,
            Err(err) => {
                tracing::warn!(error = %err, "failed to build tray icon");
                return;
            }
        };

        let open_item = MenuItem::new("Open Dashboard", true, None);
        let toggle_label = if kill_switch.is_killed() {
            "Resume Relay"
        } else {
            "Pause Relay (Kill Switch)"
        };
        let toggle_item = MenuItem::new(toggle_label, true, None);
        let quit_item = MenuItem::new("Quit Meldkin", true, None);

        let menu = Menu::new();
        let _ = menu.append(&open_item);
        let _ = menu.append(&toggle_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        let _tray = match TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Meldkin Desktop — Local MCP Agent")
            .with_icon(icon)
            .build()
        {
            Ok(t) => t,
            Err(err) => {
                tracing::warn!(error = %err, "failed to create system tray icon");
                return;
            }
        };

        let open_id = open_item.id().clone();
        let toggle_id = toggle_item.id().clone();
        let quit_id = quit_item.id().clone();
        let url = format!("http://127.0.0.1:{port}");
        let mut last_killed = kill_switch.is_killed();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            pump_win32_messages();

            let now_killed = kill_switch.is_killed();
            if now_killed != last_killed {
                last_killed = now_killed;
                toggle_item.set_text(if now_killed {
                    "Resume Relay"
                } else {
                    "Pause Relay (Kill Switch)"
                });
            }

            while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
                if let TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } = ev
                {
                    open_url(&url);
                }
            }

            while let Ok(ev) = MenuEvent::receiver().try_recv() {
                if ev.id == open_id {
                    open_url(&url);
                } else if ev.id == toggle_id {
                    let next = !kill_switch.is_killed();
                    kill_switch.set_killed(next);
                } else if ev.id == quit_id {
                    let _ = shutdown_tx.send(true);
                    return;
                }
            }

            std::thread::sleep(Duration::from_millis(25));
        }
    })
}

fn pump_win32_messages() {
    // SAFETY: `msg` is zero-initialized on the stack and `PeekMessageW` with `hwnd = 0`
    // only dequeues messages belonging to this dedicated tray thread.
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn open_url(url: &str) {
    let _ = std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
}

/// Generates a 32x32 RGBA Meldkin badge icon (Obsidian background + Emerald `M`).
pub fn build_tray_rgba_icon() -> Vec<u8> {
    let size = ICON_SIZE as usize;
    let mut rgba = vec![0u8; size * size * 4];

    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            // Rounded square mask (margin 2px).
            let inside = (2..size - 2).contains(&x) && (2..size - 2).contains(&y);
            if !inside {
                continue;
            }
            let border = x == 2 || x == size - 3 || y == 2 || y == size - 3;

            // Stylized 'M' glyph inside [7..25] x [8..24].
            let in_left_leg = (8..=10).contains(&x) && (8..=23).contains(&y);
            let in_right_leg = (21..=23).contains(&x) && (8..=23).contains(&y);
            let in_left_diag = (10..=16).contains(&x)
                && (8..=18).contains(&y)
                && ((x as isize - 10) - (y as isize - 8)).abs() <= 1;
            let in_right_diag = (15..=21).contains(&x)
                && (8..=18).contains(&y)
                && ((21 - x as isize) - (y as isize - 8)).abs() <= 1;

            let is_glyph = in_left_leg || in_right_leg || in_left_diag || in_right_diag;
            if is_glyph {
                // Emerald #10B981
                rgba[idx] = 0x10;
                rgba[idx + 1] = 0xB9;
                rgba[idx + 2] = 0x81;
                rgba[idx + 3] = 0xFF;
            } else if border {
                rgba[idx] = 0x10;
                rgba[idx + 1] = 0xB9;
                rgba[idx + 2] = 0x81;
                rgba[idx + 3] = 0x99;
            } else {
                // Obsidian #09090B
                rgba[idx] = 0x09;
                rgba[idx + 1] = 0x09;
                rgba[idx + 2] = 0x0B;
                rgba[idx + 3] = 0xFF;
            }
        }
    }
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_rgba_icon_has_expected_dimensions_and_pixels() {
        let rgba = build_tray_rgba_icon();
        assert_eq!(rgba.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
        assert!(rgba
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] == 0x10 && px[1] == 0xB9 && px[2] == 0x81));
    }
}

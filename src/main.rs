#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
mod discovery;
mod folder_setup;
mod lan_http;
mod state;
mod sys_win;
mod win_native;
mod zip_dir;

use crate::api::{
    handle_app_quit, perform_start_host, perform_stop_host, restore_persistent_host,
    start_local_control_server, sync_host_network, StartHostReq,
};
use crate::state::{AppConfig, AppSignal, AppState, PendingStart};
use chrono::Utc;
use rand::Rng;
use std::path::PathBuf;
use std::sync::Arc;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon as WinIcon, WindowBuilder};
use tokio::time::{interval, Duration};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon as TrayImg, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use wry::WebViewBuilder;

#[derive(Debug, Clone)]
enum UserEvent {
    Signal(AppSignal),
    TrayClick,
    MenuAction(String),
}

fn make_icon_rgba(bg_r: u8, bg_g: u8, bg_b: u8) -> Vec<u8> {
    let size: usize = 32;
    let mut buf = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            let dx = x as i32 - 15;
            let dy = y as i32 - 15;
            if dx * dx + dy * dy > 14 * 14 {
                continue;
            }
            let b_glyph = (x >= 8 && x <= 9 && y >= 10 && y <= 22)
                || (x >= 8 && x <= 13 && (y == 10 || y == 11 || y == 15 || y == 16 || y == 21 || y == 22))
                || (x >= 13 && x <= 14 && ((y >= 11 && y <= 15) || (y >= 17 && y <= 21)));
            let z_top = x >= 17 && x <= 23 && (y == 10 || y == 11);
            let z_bot = x >= 17 && x <= 23 && (y == 21 || y == 22);
            let z_diag = y >= 12 && y <= 20 && ((x as i32) - (22 - ((y as i32 - 11) * 5 / 10))).abs() <= 1;
            if b_glyph || z_top || z_bot || z_diag {
                buf[idx] = 255;
                buf[idx + 1] = 255;
                buf[idx + 2] = 255;
                buf[idx + 3] = 255;
            } else {
                buf[idx] = bg_r;
                buf[idx + 1] = bg_g;
                buf[idx + 2] = bg_b;
                buf[idx + 3] = 255;
            }
        }
    }
    buf
}

fn resolve_initial_share_dir(data_dir: &PathBuf) -> PathBuf {
    let cfg_path = data_dir.join("config.json");
    if let Ok(raw) = std::fs::read_to_string(cfg_path) {
        if let Ok(cfg) = serde_json::from_str::<AppConfig>(&raw) {
            if let Some(dir) = cfg.share_dir {
                let pb = PathBuf::from(&dir);
                if sys_win::validate_share_dir(&pb).is_ok() {
                    return pb;
                }
            }
        }
    }
    sys_win::get_desktop_share_dir()
}

fn main() {
    let start_in_tray = std::env::args().any(|a| a.eq_ignore_ascii_case("--tray"));

    let _single_instance = match win_native::acquire_single_instance() {
        Some(g) => g,
        None => return,
    };

    let data_dir = sys_win::get_local_app_data();
    let wv_dir = data_dir.join("webview2");
    let _ = std::fs::create_dir_all(&wv_dir);
    std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", &wv_dir);

    let share_dir = resolve_initial_share_dir(&data_dir);
    folder_setup::ensure_folder_branding(&share_dir, &data_dir);
    let elevated = sys_win::is_elevated();
    let unclean =
        data_dir.join("active_session.json").exists() && !data_dir.join("studio_state.json").exists();

    let api_token: String = {
        let mut rng = rand::thread_rng();
        (0..32)
            .map(|_| format!("{:x}", rng.gen_range(0u8..16)))
            .collect()
    };

    let state = AppState::new(api_token, share_dir, data_dir.clone(), elevated, unclean);

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to start Tokio runtime"),
    );

    let local_port = rt
        .block_on(start_local_control_server(state.clone()))
        .expect("Failed to start local control server");

    {
        let st = state.clone();
        rt.spawn(async move {
            let _ = tokio::task::spawn_blocking(sys_win::ensure_discovery_firewall_private).await;
            let auto_en = tokio::task::spawn_blocking(sys_win::is_autostart_enabled)
                .await
                .unwrap_or(false);
            *st.autostart_enabled.write().await = auto_en;

            let init_net = tokio::task::spawn_blocking(sys_win::get_net_info)
                .await
                .unwrap_or_default();
            *st.cached_net.write().await = init_net;
            let init_drives = tokio::task::spawn_blocking(sys_win::list_mapped_drives)
                .await
                .unwrap_or_default();
            *st.cached_drives.write().await = init_drives;

            discovery::spawn_discovery_tasks(st.clone());
            st.log("INFO", "BZShare ready.").await;
            restore_persistent_host(st.clone()).await;

            let pending_path = st.pending_start_path();
            if st.is_elevated && pending_path.exists() {
                if let Ok(raw) = std::fs::read_to_string(&pending_path) {
                    let _ = std::fs::remove_file(&pending_path);
                    if let Ok(p) = serde_json::from_str::<PendingStart>(&raw) {
                        let _ = perform_start_host(
                            st.clone(),
                            StartHostReq {
                                duration_mins: p.duration_mins,
                                enable_smb: p.enable_smb,
                                enable_web: p.enable_web,
                                persistent: p.persistent,
                            },
                        )
                        .await;
                    }
                }
            }

            let mut tick = interval(Duration::from_secs(2));
            let mut last_fp: u64 = 0;
            let mut bg_ticks: u32 = 0;
            loop {
                tick.tick().await;
                bg_ticks = bg_ticks.wrapping_add(1);

                let (is_active, expired, smb_active) = {
                    let guard = st.host.read().await;
                    match guard.as_ref() {
                        Some(h) if h.active => (
                            true,
                            h.expires_at.map(|e| Utc::now() >= e).unwrap_or(false),
                            h.smb_enabled,
                        ),
                        _ => (false, false, false),
                    }
                };

                // Zero-subprocess IPv4 check every 6s; only invoke PowerShell if Wi-Fi/IP changed
                if bg_ticks % 3 == 0 {
                    let cached_ip = st.cached_net.read().await.ip.clone();
                    let quick_ip = tokio::task::spawn_blocking(sys_win::fast_local_ipv4)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let ip_changed = !quick_ip.is_empty() && quick_ip != cached_ip;
                    let offline_recheck = quick_ip.is_empty() && (bg_ticks % 30 == 0);
                    if ip_changed || offline_recheck {
                        let net = tokio::task::spawn_blocking(sys_win::get_net_info)
                            .await
                            .unwrap_or_default();
                        *st.cached_net.write().await = net.clone();
                        if is_active {
                            sync_host_network(&st, &net).await;
                        }
                    }
                }

                if expired {
                    st.log("WARN", "Session timer expired. Share automatically locked.")
                        .await;
                    let _ = perform_stop_host(st.clone()).await;
                    last_fp = 0;
                } else if is_active {
                    if bg_ticks % 10 == 0 {
                        win_native::pulse_keep_awake();
                    }
                    if smb_active && st.is_elevated {
                        let cur_dir = st.share_dir.read().await.clone();
                        let fp = folder_setup::folder_fingerprint(&cur_dir);
                        if fp != last_fp {
                            last_fp = fp;
                            let dir = cur_dir.to_string_lossy().to_string();
                            let _ = tokio::task::spawn_blocking(move || sys_win::sync_folder_acl(&dir)).await;
                        }
                    }
                } else {
                    last_fp = 0;
                }
            }
        });
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    {
        let p = proxy.clone();
        rt.block_on(async {
            *state.signal_cb.lock().await = Some(Box::new(move |sig| {
                let _ = p.send_event(UserEvent::Signal(sig));
            }));
        });
    }

    let idle_rgba = make_icon_rgba(29, 29, 31);
    let active_rgba = make_icon_rgba(52, 199, 89);

    let win_icon = WinIcon::from_rgba(idle_rgba.clone(), 32, 32).ok();
    let window = WindowBuilder::new()
        .with_title("BZShare")
        .with_inner_size(LogicalSize::new(940.0, 680.0))
        .with_min_inner_size(LogicalSize::new(760.0, 560.0))
        .with_visible(!start_in_tray)
        .with_window_icon(win_icon)
        .build(&event_loop)
        .expect("Failed to create window");

    let ui_url = format!("http://127.0.0.1:{local_port}/");
    let _webview = WebViewBuilder::new(&window)
        .with_url(&ui_url)
        .build()
        .expect("Failed to initialize WebView2");

    let tray_menu = Menu::new();
    let mi_show = MenuItem::with_id("show", "Open BZShare", true, None);
    let mi_stop = MenuItem::with_id("stop", "Stop & Lock Now", true, None);
    let mi_exit = MenuItem::with_id("exit", "Quit BZShare", true, None);
    let _ = tray_menu.append(&mi_show);
    let _ = tray_menu.append(&mi_stop);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&mi_exit);

    let tray_idle_icon = TrayImg::from_rgba(idle_rgba, 32, 32).expect("tray icon");
    let tray_active_icon = TrayImg::from_rgba(active_rgba, 32, 32).expect("tray active icon");

    let tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("BZShare — Locked")
        .with_icon(tray_idle_icon.clone())
        .build()
        .expect("Failed to build tray icon");

    let p_tray = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = ev
        {
            let _ = p_tray.send_event(UserEvent::TrayClick);
        }
    }));

    let p_menu = proxy.clone();
    MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
        let _ = p_menu.send_event(UserEvent::MenuAction(ev.id.0));
    }));

    let state_loop = state.clone();
    let rt_loop = rt.clone();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let keep_tray = rt_loop.block_on(async {
                    let active = state_loop
                        .host
                        .read()
                        .await
                        .as_ref()
                        .map(|h| h.active)
                        .unwrap_or(false);
                    let auto = *state_loop.autostart_enabled.read().await;
                    active || auto
                });
                if keep_tray {
                    window.set_visible(false);
                } else {
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::TrayClick) => {
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
            }
            Event::UserEvent(UserEvent::MenuAction(id)) => match id.as_str() {
                "show" => {
                    window.set_visible(true);
                    window.set_minimized(false);
                    window.set_focus();
                }
                "stop" => {
                    let st = state_loop.clone();
                    rt_loop.spawn(async move {
                        let _ = perform_stop_host(st).await;
                    });
                }
                "exit" => {
                    rt_loop.block_on(handle_app_quit(state_loop.clone()));
                    *control_flow = ControlFlow::Exit;
                }
                _ => {}
            },
            Event::UserEvent(UserEvent::Signal(sig)) => match sig {
                AppSignal::TrayIdle => {
                    let _ = tray_icon.set_icon(Some(tray_idle_icon.clone()));
                    let _ = tray_icon.set_tooltip(Some("BZShare — Locked"));
                }
                AppSignal::TrayActive(tip) => {
                    let _ = tray_icon.set_icon(Some(tray_active_icon.clone()));
                    let _ = tray_icon.set_tooltip(Some(&tip));
                }
                AppSignal::ExitApp => {
                    *control_flow = ControlFlow::Exit;
                }
            },
            Event::LoopDestroyed => {
                rt_loop.block_on(handle_app_quit(state_loop.clone()));
            }
            _ => {}
        }
    });
}


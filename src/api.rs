use crate::folder_setup;
use crate::lan_http::{generate_qr_svg, start_lan_web_server, stop_lan_web_server};
use crate::state::{
    AppSignal, AppState, DiscoveredPeer, HostSession, LogEntry, PendingStart, PersistentHostConfig,
    WebClientInfo, SMB_SHARE_NAME, SMB_USER_NAME, WEB_PORT,
};
use crate::sys_win::{self, MappedDriveInfo, NetInfo, SecurityAudit, SmbSessionInfo};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

const DESKTOP_HTML: &str = include_str!("../ui/desktop/index.html");
const DESKTOP_CSS: &str = include_str!("../ui/desktop/style.css");
const DESKTOP_JS: &str = include_str!("../ui/desktop/app.js");

pub async fn start_local_control_server(state: Arc<AppState>) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed binding localhost API: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Local addr error: {e}"))?
        .port();

    let app = Router::new()
        .route("/", get(desktop_ui_handler))
        .route("/assets/style.css", get(desktop_css_handler))
        .route("/assets/app.js", get(desktop_js_handler))
        .route("/api/state", get(get_state_handler))
        .route("/api/host/start", post(start_host_handler))
        .route("/api/host/stop", post(stop_host_handler))
        .route("/api/host/open-folder", post(open_folder_handler))
        .route("/api/host/change-folder", post(change_folder_handler))
        .route("/api/host/kick-smb", post(kick_smb_handler))
        .route("/api/host/kick-web", post(kick_web_handler))
        .route("/api/host/set-private", post(set_private_handler))
        .route("/api/client/connect", post(client_connect_handler))
        .route("/api/client/disconnect", post(client_disconnect_handler))
        .route("/api/client/open-url", post(client_open_url_handler))
        .route("/api/audit", get(audit_handler))
        .route("/api/audit/remove-share", post(remove_ghost_handler))
        .route("/api/network/wifi-speed", get(wifi_speed_handler))
        .route("/api/network/optimize-wifi", post(optimize_wifi_handler))
        .route("/api/app/autostart", post(set_autostart_handler))
        .route("/api/app/exit", post(exit_app_handler))
        .with_state(state);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok(port)
}

fn verify_token(state: &AppState, headers: &HeaderMap) -> Result<(), StatusCode> {
    if headers.get("x-bz-token").and_then(|v| v.to_str().ok()) == Some(state.api_token.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn desktop_ui_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    Html(DESKTOP_HTML.replace("__BZ_API_TOKEN__", &state.api_token))
}

async fn desktop_css_handler() -> Response {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], DESKTOP_CSS).into_response()
}

async fn desktop_js_handler() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        DESKTOP_JS,
    )
        .into_response()
}

#[derive(Serialize)]
struct StateSnapshot {
    is_elevated: bool,
    share_dir: String,
    autostart_enabled: bool,
    net: NetInfo,
    host: Option<HostSession>,
    remaining_secs: Option<i64>,
    smb_sessions: Vec<SmbSessionInfo>,
    web_clients: Vec<WebClientInfo>,
    peers: Vec<DiscoveredPeer>,
    mapped_drives: Vec<MappedDriveInfo>,
    logs: Vec<LogEntry>,
    unclean_shutdown: bool,
}

async fn get_state_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<StateSnapshot>, StatusCode> {
    verify_token(&state, &headers)?;

    let net = state.cached_net.read().await.clone();
    let host = state.host.read().await.clone();
    let remaining_secs = host.as_ref().and_then(|h| {
        h.expires_at.map(|exp| (exp - Utc::now()).num_seconds().max(0))
    });

    let smb_sessions = if host.as_ref().map(|h| h.active && h.smb_enabled).unwrap_or(false) {
        crate::win_native::get_smb_sessions_native(SMB_USER_NAME)
    } else {
        Vec::new()
    };

    let mapped_drives = state.cached_drives.read().await.clone();
    let share_dir = state.share_dir.read().await.to_string_lossy().to_string();
    let autostart_enabled = *state.autostart_enabled.read().await;
    let web_clients: Vec<WebClientInfo> = state.web_clients.read().await.values().cloned().collect();
    let peers: Vec<DiscoveredPeer> = state.peers.read().await.values().cloned().collect();
    let logs = state.logs.read().await.clone();
    let unclean_shutdown = *state.unclean_shutdown.read().await;

    Ok(Json(StateSnapshot {
        is_elevated: state.is_elevated,
        share_dir,
        autostart_enabled,
        net,
        host,
        remaining_secs,
        smb_sessions,
        web_clients,
        peers,
        mapped_drives,
        logs,
        unclean_shutdown,
    }))
}

#[derive(Deserialize)]
pub struct StartHostReq {
    pub duration_mins: u64,
    pub enable_smb: bool,
    pub enable_web: bool,
    #[serde(default)]
    pub persistent: bool,
}

pub async fn perform_start_host(
    state: Arc<AppState>,
    req: StartHostReq,
) -> Result<serde_json::Value, String> {
    if !req.enable_smb && !req.enable_web {
        return Err("Enable at least one mode: Windows Drive (SMB) or Mobile / Web (QR).".to_string());
    }

    let do_smb = if req.persistent { true } else { req.enable_smb };
    let do_web = req.enable_web;

    if !state.is_elevated {
        let pending = PendingStart {
            duration_mins: if req.persistent { 0 } else { req.duration_mins },
            enable_smb: do_smb,
            enable_web: do_web,
            persistent: req.persistent,
        };
        if let Ok(json) = serde_json::to_string(&pending) {
            let _ = std::fs::write(state.pending_start_path(), json);
        }
        sys_win::relaunch_as_admin()?;
        state.emit_signal(AppSignal::ExitApp).await;
        return Ok(serde_json::json!({ "ok": true, "elevating": true }));
    }

    let mut net = tokio::task::spawn_blocking(sys_win::get_net_info)
        .await
        .unwrap_or_default();
    if net.ip.is_empty() {
        return Err("No local network IP found. Connect to Wi-Fi or Ethernet first.".to_string());
    }
    if !net.network_name.is_empty() {
        state.trust_network(&net.network_name);
    }
    if net.network_category == "Public" {
        let alias = net.interface_alias.clone();
        if tokio::task::spawn_blocking(move || sys_win::set_network_private(&alias))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
        {
            net.network_category = "Private".to_string();
            state
                .log(
                    "INFO",
                    format!("Marked '{}' as a trusted Private studio Wi-Fi.", net.network_name),
                )
                .await;
        }
    }
    *state.cached_net.write().await = net.clone();

    let saved_pin = if req.persistent {
        state.load_studio_state().map(|c| c.pin).filter(|p| !p.is_empty())
    } else {
        None
    };

    let (pin, web_token) = {
        let mut rng = rand::thread_rng();
        let pin = saved_pin.unwrap_or_else(|| format!("{:04}", rng.gen_range(1000..=9999)));
        let web_token: String = (0..24)
            .map(|_| format!("{:x}", rng.gen_range(0u8..16)))
            .collect();
        (pin, web_token)
    };

    let share_dir_str = state.share_dir.read().await.to_string_lossy().to_string();
    let pin_clone = pin.clone();
    let dir_clone = share_dir_str.clone();

    let smb_res = tokio::task::spawn_blocking(move || {
        sys_win::start_host_system(&dir_clone, &pin_clone, do_smb, do_web)
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))??;

    state.web_clients.write().await.clear();
    state.blocked_ips.write().await.clear();

    let web_url = format!("http://{}:{WEB_PORT}", net.ip);
    let qr_url = format!("{web_url}/?k={pin}");
    let qr_svg = if do_web {
        generate_qr_svg(&qr_url)
    } else {
        String::new()
    };

    let now = Utc::now();
    let effective_dur = if req.persistent { 0 } else { req.duration_mins };
    let expires_at = if effective_dur > 0 {
        Some(now + Duration::minutes(effective_dur as i64))
    } else {
        None
    };

    let session = HostSession {
        active: true,
        persistent: req.persistent,
        share_dir: share_dir_str.clone(),
        pin: pin.clone(),
        smb_password: smb_res.smb_password.clone(),
        smb_enabled: do_smb,
        web_enabled: do_web,
        web_session_token: web_token,
        ip: net.ip.clone(),
        computer_name: net.computer_name.clone(),
        smb_path: format!(r"\\{}\{SMB_SHARE_NAME}", net.ip),
        smb_host_path: format!(r"\\{}\{SMB_SHARE_NAME}", net.computer_name),
        web_url,
        qr_url,
        qr_svg,
        started_at: now,
        expires_at,
        duration_mins: effective_dur,
    };

    *state.host.write().await = Some(session);
    *state.unclean_shutdown.write().await = false;

    if req.persistent {
        state.save_crash_state(false, &share_dir_str);
        state.save_studio_state(Some(&PersistentHostConfig {
            active: true,
            pin: pin.clone(),
            smb_password: smb_res.smb_password.clone(),
            share_dir: share_dir_str,
            smb_enabled: do_smb,
            web_enabled: do_web,
        }));
    } else {
        state.save_studio_state(None);
        state.save_crash_state(true, &share_dir_str);
    }

    if do_web {
        if let Err(e) = start_lan_web_server(state.clone()).await {
            let _ = perform_stop_host(state.clone()).await;
            return Err(e);
        }
    }

    if let Some(w) = &smb_res.warning {
        state.log("WARN", w.clone()).await;
    }
    state
        .log(
            "INFO",
            format!(
                "Sharing started on {} (PIN: {} | SMB: {} | Web/QR: {})",
                net.ip,
                pin,
                if do_smb { "On" } else { "Off" },
                if do_web { "On" } else { "Off" }
            ),
        )
        .await;
    state
        .emit_signal(AppSignal::TrayActive(format!(
            "BZShare — Active (PIN: {pin})"
        )))
        .await;

    Ok(serde_json::json!({ "ok": true, "warning": smb_res.warning }))
}

pub async fn perform_stop_host(state: Arc<AppState>) -> Result<(), String> {
    stop_lan_web_server(&state).await;
    let dir = state.share_dir.read().await.to_string_lossy().to_string();
    *state.host.write().await = None;
    state.web_clients.write().await.clear();
    state.blocked_ips.write().await.clear();
    *state.unclean_shutdown.write().await = false;
    state.save_crash_state(false, &dir);
    state.save_studio_state(None);

    if state.is_elevated {
        let dir_c = dir.clone();
        let _ = tokio::task::spawn_blocking(move || sys_win::stop_host_system(&dir_c)).await;
    }

    state
        .log("INFO", "Sharing stopped. Share, firewall rules, and isolated account locked.")
        .await;
    state.emit_signal(AppSignal::TrayIdle).await;
    Ok(())
}

fn sanitize_ui_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("CategoryInfo")
        || trimmed.contains("FullyQualifiedErrorId")
        || trimmed.contains("At line:")
    {
        let first = trimmed
            .lines()
            .map(|l| l.trim())
            .find(|l| !l.is_empty())
            .unwrap_or("Unable to complete operation.");
        let clean = first.split("At line:").next().unwrap_or(first).trim();
        let short: String = clean.chars().take(115).collect();
        return format!("{short} — see Security log for details.");
    }
    if trimmed.chars().count() > 150 {
        let short: String = trimmed.chars().take(140).collect();
        return format!("{short}...");
    }
    trimmed.to_string()
}

async fn start_host_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StartHostReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    match perform_start_host(state.clone(), req).await {
        Ok(v) => Ok(Json(v)),
        Err(e) => {
            state.log("ERROR", format!("Start sharing failed: {e}")).await;
            let clean = sanitize_ui_error(&e);
            Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": clean }))))
        }
    }
}

async fn stop_host_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_token(&state, &headers)?;
    let _ = perform_stop_host(state).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn open_folder_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_token(&state, &headers)?;
    let dir = state.share_dir.read().await.to_string_lossy().to_string();
    sys_win::open_in_explorer(&dir);
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn change_folder_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    let active_now = state
        .host
        .read()
        .await
        .as_ref()
        .map(|h| h.active)
        .unwrap_or(false);
    if active_now {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Stop sharing before changing the isolated folder." })),
        ));
    }

    let cur_dir = state.share_dir.read().await.to_string_lossy().to_string();
    let picked = tokio::task::spawn_blocking(move || sys_win::pick_folder_dialog(&cur_dir))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;

    let Some(picked_str) = picked else {
        return Ok(Json(serde_json::json!({ "ok": true, "cancelled": true })));
    };

    let pb = PathBuf::from(&picked_str);
    let validated = sys_win::validate_share_dir(&pb)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;

    let data_dir = state.data_dir.clone();
    let val_clone = validated.clone();
    let _ = tokio::task::spawn_blocking(move || folder_setup::ensure_folder_branding(&val_clone, &data_dir)).await;

    *state.share_dir.write().await = validated.clone();
    state.save_custom_share_dir(&validated);
    let shown = validated.to_string_lossy().to_string();
    state
        .log("INFO", format!("Changed isolated folder to: {shown}"))
        .await;

    Ok(Json(serde_json::json!({ "ok": true, "share_dir": shown })))
}

#[derive(Deserialize)]
struct AutostartReq {
    enabled: bool,
}

async fn set_autostart_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AutostartReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    let en = req.enabled;
    let res = tokio::task::spawn_blocking(move || sys_win::set_autostart(en))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    match res {
        Ok(_) => {
            *state.autostart_enabled.write().await = en;
            state
                .log(
                    "INFO",
                    if en {
                        "Enabled silent startup in System Tray with Windows."
                    } else {
                        "Disabled automatic startup with Windows."
                    },
                )
                .await;
            Ok(Json(serde_json::json!({ "ok": true, "enabled": en })))
        }
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e })))),
    }
}

#[derive(Deserialize)]
struct IpReq {
    ip: String,
}

async fn kick_smb_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<IpReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    let ip = req.ip.clone();
    let res = tokio::task::spawn_blocking(move || sys_win::kick_smb_client(&ip))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    match res {
        Ok(_) => {
            state.log("WARN", format!("Disconnected SMB client {}", req.ip)).await;
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e })))),
    }
}

async fn kick_web_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<IpReq>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_token(&state, &headers)?;
    state.blocked_ips.write().await.insert(req.ip.clone());
    if let Some(c) = state.web_clients.write().await.get_mut(&req.ip) {
        c.blocked = true;
    }
    state.log("WARN", format!("Blocked web client {}", req.ip)).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct SetPrivateReq {
    alias: String,
}

async fn set_private_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SetPrivateReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    if !state.is_elevated {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Changing network profile requires Administrator privileges." })),
        ));
    }
    let alias = req.alias.clone();
    let res = tokio::task::spawn_blocking(move || sys_win::set_network_private(&alias))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    match res {
        Ok(_) => {
            let fresh_net = tokio::task::spawn_blocking(sys_win::get_net_info)
                .await
                .unwrap_or_default();
            if !fresh_net.network_name.is_empty() {
                state.trust_network(&fresh_net.network_name);
            }
            *state.cached_net.write().await = fresh_net;
            state.log("INFO", "Network switched to Private and saved as trusted studio Wi-Fi.").await;
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e })))),
    }
}

#[derive(Deserialize)]
struct ClientConnectReq {
    ip: String,
    #[serde(default)]
    host_name: Option<String>,
    share_name: Option<String>,
    username: Option<String>,
    pin: String,
    drive_letter: Option<String>,
    #[serde(default)]
    persistent: bool,
}

async fn client_connect_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ClientConnectReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    let ip = req.ip.trim().to_string();
    let host_name = req.host_name.clone();
    let share = req.share_name.unwrap_or_else(|| SMB_SHARE_NAME.to_string());
    let user = req.username.unwrap_or_else(|| SMB_USER_NAME.to_string());
    let pin = req.pin.trim().to_string();
    let drive = req.drive_letter.unwrap_or_else(|| "S".to_string());
    let persistent = req.persistent;

    if ip.is_empty() || pin.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Host IP and PIN are required." })),
        ));
    }

    let res = tokio::task::spawn_blocking(move || {
        sys_win::connect_client_smb(&ip, host_name.as_deref(), &share, &user, &pin, &drive, persistent)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;

    match res {
        Ok(msg) => {
            let drives = tokio::task::spawn_blocking(sys_win::list_mapped_drives)
                .await
                .unwrap_or_default();
            *state.cached_drives.write().await = drives;
            state.log("INFO", msg.clone()).await;
            Ok(Json(serde_json::json!({ "ok": true, "message": msg })))
        }
        Err(e) => {
            state.log("ERROR", e.clone()).await;
            Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e }))))
        }
    }
}

#[derive(Deserialize)]
struct ClientDisconnectReq {
    drive_letter: String,
    #[serde(default)]
    remote: Option<String>,
}

async fn client_disconnect_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ClientDisconnectReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    let drive = req.drive_letter.clone();
    let remote = req.remote.clone();
    let res = tokio::task::spawn_blocking(move || sys_win::disconnect_client_smb(&drive, remote.as_deref()))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    match res {
        Ok(msg) => {
            let drives = tokio::task::spawn_blocking(sys_win::list_mapped_drives)
                .await
                .unwrap_or_default();
            *state.cached_drives.write().await = drives;
            state.log("INFO", msg.clone()).await;
            Ok(Json(serde_json::json!({ "ok": true, "message": msg })))
        }
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e })))),
    }
}

#[derive(Deserialize)]
struct OpenUrlReq {
    url: String,
}

async fn client_open_url_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<OpenUrlReq>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_token(&state, &headers)?;
    if req.url.starts_with("http://") || req.url.starts_with("https://") {
        sys_win::open_url_in_browser(&req.url);
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn audit_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<SecurityAudit>, StatusCode> {
    verify_token(&state, &headers)?;
    let audit = tokio::task::spawn_blocking(sys_win::audit_system)
        .await
        .unwrap_or(SecurityAudit {
            ghost_shares: Vec::new(),
            bzshare_share_active: false,
            bzshare_user_enabled: false,
            firewall_rules_count: 0,
            registry_safe: true,
            registry_issues: Vec::new(),
            network_category: "Unknown".to_string(),
        });
    Ok(Json(audit))
}

#[derive(Deserialize)]
struct RemoveGhostReq {
    name: String,
}

async fn remove_ghost_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RemoveGhostReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers).map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    if !state.is_elevated {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Removing Windows shares requires Administrator privileges." })),
        ));
    }
    let name = req.name.clone();
    let res = tokio::task::spawn_blocking(move || sys_win::remove_ghost_share(&name))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    match res {
        Ok(_) => {
            state.log("INFO", format!("Removed forgotten share '{}'", req.name)).await;
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e })))),
    }
}

pub async fn handle_app_quit(state: Arc<AppState>) {
    let is_persistent = state
        .host
        .read()
        .await
        .as_ref()
        .map(|h| h.active && h.persistent)
        .unwrap_or(false);
    if is_persistent {
        stop_lan_web_server(&state).await;
    } else {
        let _ = perform_stop_host(state).await;
    }
}

pub async fn restore_persistent_host(state: Arc<AppState>) {
    let Some(cfg) = state.load_studio_state() else { return };
    if !cfg.active {
        return;
    }

    let audit = tokio::task::spawn_blocking(sys_win::audit_system)
        .await
        .ok();
    let share_still_live = audit
        .map(|a| a.bzshare_share_active && a.bzshare_user_enabled)
        .unwrap_or(false);

    if !share_still_live {
        state.save_studio_state(None);
        return;
    }

    let cfg_path = PathBuf::from(&cfg.share_dir);
    if cfg_path.is_dir() {
        *state.share_dir.write().await = cfg_path;
    }

    let net = state.cached_net.read().await.clone();
    let web_token: String = {
        let mut rng = rand::thread_rng();
        (0..24)
            .map(|_| format!("{:x}", rng.gen_range(0u8..16)))
            .collect()
    };

    let web_url = format!("http://{}:{WEB_PORT}", net.ip);
    let qr_url = format!("{web_url}/?k={}", cfg.pin);
    let qr_svg = if cfg.web_enabled && !net.ip.is_empty() {
        generate_qr_svg(&qr_url)
    } else {
        String::new()
    };

    let session = HostSession {
        active: true,
        persistent: true,
        share_dir: cfg.share_dir.clone(),
        pin: cfg.pin.clone(),
        smb_password: cfg.smb_password.clone(),
        smb_enabled: cfg.smb_enabled,
        web_enabled: cfg.web_enabled,
        web_session_token: web_token,
        ip: net.ip.clone(),
        computer_name: net.computer_name.clone(),
        smb_path: format!(r"\\{}\{SMB_SHARE_NAME}", net.ip),
        smb_host_path: format!(r"\\{}\{SMB_SHARE_NAME}", net.computer_name),
        web_url,
        qr_url,
        qr_svg,
        started_at: Utc::now(),
        expires_at: None,
        duration_mins: 0,
    };

    *state.host.write().await = Some(session);
    if cfg.web_enabled {
        let _ = start_lan_web_server(state.clone()).await;
    }
    state
        .log(
            "INFO",
            format!("Restored Always-On Studio share (PIN: {}).", cfg.pin),
        )
        .await;
    state
        .emit_signal(AppSignal::TrayActive(format!(
            "BZShare — Always-On (PIN: {})",
            cfg.pin
        )))
        .await;
}

async fn exit_app_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_token(&state, &headers)?;
    handle_app_quit(state.clone()).await;
    state.emit_signal(AppSignal::ExitApp).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn sync_host_network(state: &Arc<AppState>, net: &NetInfo) {
    if net.ip.is_empty() {
        return;
    }
    let changed_ip = {
        let mut guard = state.host.write().await;
        if let Some(h) = guard.as_mut() {
            if h.active && h.ip != net.ip {
                let old_ip = h.ip.clone();
                h.ip = net.ip.clone();
                h.smb_path = format!(r"\\{}\{SMB_SHARE_NAME}", net.ip);
                h.web_url = format!("http://{}:{WEB_PORT}", net.ip);
                h.qr_url = format!("{}/?k={}", h.web_url, h.pin);
                h.qr_svg = if h.web_enabled {
                    generate_qr_svg(&h.qr_url)
                } else {
                    String::new()
                };
                Some((old_ip, net.ip.clone(), net.network_category.clone()))
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some((old_ip, new_ip, cat)) = changed_ip {
        state
            .log(
                "WARN",
                format!("Wi-Fi/network changed ({old_ip} -> {new_ip}). QR code, SMB path, and discovery updated."),
            )
            .await;
        if cat == "Public" {
            if state.is_network_trusted(&net.network_name) {
                let alias = net.interface_alias.clone();
                if tokio::task::spawn_blocking(move || sys_win::set_network_private(&alias))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some()
                {
                    let mut updated = net.clone();
                    updated.network_category = "Private".to_string();
                    *state.cached_net.write().await = updated;
                    state
                        .log(
                            "INFO",
                            format!("Recognized trusted studio Wi-Fi '{}' and restored Private profile.", net.network_name),
                        )
                        .await;
                }
            } else {
                state
                    .log(
                        "WARN",
                        "New Wi-Fi is untrusted (Public). Firewall remains locked unless you click 'Switch to Private'.",
                    )
                    .await;
            }
        }
    }
}



async fn wifi_speed_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<sys_win::WifiSpeedInfo>, StatusCode> {
    verify_token(&state, &headers)?;
    let info = tokio::task::spawn_blocking(sys_win::get_wifi_speed_info)
        .await
        .unwrap_or_default();
    Ok(Json(info))
}

async fn optimize_wifi_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    verify_token(&state, &headers)
        .map_err(|s| (s, Json(serde_json::json!({ "error": "Unauthorized" }))))?;
    if !state.is_elevated {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Wi-Fi optimization requires Administrator privileges." })),
        ));
    }
    let res = tokio::task::spawn_blocking(sys_win::optimize_wifi_for_lan)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
        })?;
    match res {
        Ok(r) => {
            if r.restarted_adapter {
                let fresh_net = tokio::task::spawn_blocking(sys_win::get_net_info)
                    .await
                    .unwrap_or_default();
                *state.cached_net.write().await = fresh_net;
            }
            if r.changed.is_empty() {
                state
                    .log("INFO", "Wi-Fi adapter is already optimized for LAN transfers.")
                    .await;
            } else {
                state
                    .log(
                        "INFO",
                        format!("Optimized Wi-Fi for LAN speed: {}", r.changed.join("; ")),
                    )
                    .await;
            }
            Ok(Json(serde_json::json!({
                "ok": true,
                "changed": r.changed,
                "restarted_adapter": r.restarted_adapter,
                "info": r.info
            })))
        }
        Err(e) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": sanitize_ui_error(&e) })),
        )),
    }
}

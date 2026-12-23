use crate::state::{AppState, WebClientInfo, SMB_SHARE_NAME, SMB_USER_NAME, WEB_PORT};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use qrcode::render::svg;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::io::ReaderStream;

const MOBILE_HTML: &str = include_str!("../ui/mobile/index.html");
const MOBILE_CSS: &str = include_str!("../ui/mobile/style.css");
const MOBILE_JS: &str = include_str!("../ui/mobile/app.js");

pub fn generate_qr_svg(data: &str) -> String {
    match QrCode::new(data.as_bytes()) {
        Ok(code) => code
            .render::<svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .dark_color(svg::Color("#1D1D1F"))
            .light_color(svg::Color("#FFFFFF"))
            .build(),
        Err(_) => String::new(),
    }
}

pub async fn start_lan_web_server(state: Arc<AppState>) -> Result<(), String> {
    stop_lan_web_server(&state).await;

    let listener = TcpListener::bind(format!("0.0.0.0:{WEB_PORT}"))
        .await
        .map_err(|e| format!("Web port {WEB_PORT} is unavailable: {e}"))?;

    let (tx, rx) = oneshot::channel::<()>();
    {
        let mut guard = state.web_shutdown.lock().await;
        *guard = Some(tx);
    }

    let app = Router::new()
        .route("/", get(index_handler))
        .route("/m/style.css", get(css_handler))
        .route("/m/app.js", get(js_handler))
        .route("/m/status", get(status_handler))
        .route("/m/login", post(login_handler))
        .route("/m/list", get(list_handler))
        .route("/m/download", get(download_handler))
        .route("/m/download-zip", get(download_zip_handler))
        .route(
            "/m/upload",
            post(upload_handler).layer(DefaultBodyLimit::disable()),
        )
        .route("/m/mkdir", post(mkdir_handler))
        .route("/m/delete", post(delete_handler))
        .with_state(state.clone());

    tokio::spawn(async move {
        let srv = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = rx.await;
        });
        let _ = srv.await;
    });

    Ok(())
}

pub async fn stop_lan_web_server(state: &Arc<AppState>) {
    let mut guard = state.web_shutdown.lock().await;
    if let Some(tx) = guard.take() {
        let _ = tx.send(());
    }
}

async fn css_handler() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
        ],
        MOBILE_CSS,
    )
        .into_response()
}

async fn js_handler() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
        ],
        MOBILE_JS,
    )
        .into_response()
}

fn detect_device(headers: &HeaderMap) -> String {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if ua.contains("iphone") {
        "iPhone".to_string()
    } else if ua.contains("ipad") {
        "iPad".to_string()
    } else if ua.contains("android") {
        "Android".to_string()
    } else if ua.contains("windows") {
        "Windows PC".to_string()
    } else if ua.contains("mac os") || ua.contains("macintosh") {
        "Mac".to_string()
    } else {
        "Web Browser".to_string()
    }
}

fn extract_auth_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some(val) = part.trim().strip_prefix("bz_auth=") {
            return Some(val.to_string());
        }
    }
    None
}

async fn check_access(
    state: &Arc<AppState>,
    addr: SocketAddr,
    headers: &HeaderMap,
) -> Result<PathBuf, StatusCode> {
    let ip = addr.ip().to_string();
    if state.blocked_ips.read().await.contains(&ip) {
        return Err(StatusCode::FORBIDDEN);
    }

    let host = state.host.read().await;
    let session = match host.as_ref() {
        Some(h) if h.active && h.web_enabled => h,
        _ => return Err(StatusCode::SERVICE_UNAVAILABLE),
    };

    if extract_auth_cookie(headers).as_deref() != Some(session.web_session_token.as_str()) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let root = PathBuf::from(&session.share_dir);
    drop(host);

    record_client_activity(state, &ip, headers, false, false).await;
    Ok(root)
}

async fn record_client_activity(
    state: &Arc<AppState>,
    ip: &str,
    headers: &HeaderMap,
    inc_dl: bool,
    inc_ul: bool,
) {
    let now = chrono::Local::now().format("%H:%M:%S").to_string();
    let dev = detect_device(headers);
    let is_blocked = state.blocked_ips.read().await.contains(ip);
    let mut map = state.web_clients.write().await;
    let entry = map.entry(ip.to_string()).or_insert_with(|| WebClientInfo {
        ip: ip.to_string(),
        device: dev.clone(),
        first_seen: now.clone(),
        last_seen: now.clone(),
        downloads: 0,
        uploads: 0,
        blocked: is_blocked,
    });
    entry.last_seen = now;
    entry.device = dev;
    entry.blocked = is_blocked;
    if inc_dl {
        entry.downloads += 1;
    }
    if inc_ul {
        entry.uploads += 1;
    }
}

fn resolve_jailed_path(root: &Path, rel: &str) -> Result<PathBuf, StatusCode> {
    let canon_root = std::fs::canonicalize(root).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut candidate = canon_root.clone();
    for seg in rel.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(StatusCode::BAD_REQUEST);
        }
        candidate.push(seg);
    }

    if candidate.exists() {
        let canon = std::fs::canonicalize(&candidate).map_err(|_| StatusCode::NOT_FOUND)?;
        if !canon.starts_with(&canon_root) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(canon)
    } else {
        let parent = candidate.parent().ok_or(StatusCode::BAD_REQUEST)?;
        let canon_parent = std::fs::canonicalize(parent).map_err(|_| StatusCode::NOT_FOUND)?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(StatusCode::FORBIDDEN);
        }
        for c in candidate.components() {
            if matches!(c, Component::ParentDir) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(candidate)
    }
}

async fn index_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip = addr.ip().to_string();
    if state.blocked_ips.read().await.contains(&ip) {
        return (
            StatusCode::FORBIDDEN,
            Html("<h3 style='font-family:sans-serif;text-align:center;margin-top:40px'>Access revoked by host.</h3>"),
        )
            .into_response();
    }

    if let Some(k) = q.get("k") {
        let token_opt = {
            let host = state.host.read().await;
            host.as_ref().and_then(|h| {
                if h.active && h.web_enabled && h.pin == *k {
                    Some(h.web_session_token.clone())
                } else {
                    None
                }
            })
        };
        if let Some(token) = token_opt {
            record_client_activity(&state, &ip, &headers, false, false).await;
            let mut resp = Redirect::to("/").into_response();
            let cookie = format!("bz_auth={token}; Path=/; HttpOnly; SameSite=Lax");
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, hv);
            }
            return resp;
        }
    }

    (
        [(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")],
        Html(MOBILE_HTML),
    )
        .into_response()
}

#[derive(Serialize)]
struct MobileStatus {
    authed: bool,
    blocked: bool,
    computer_name: String,
    smb_enabled: bool,
    smb_host: String,
    smb_share: String,
    smb_user: String,
    smb_pass: String,
}

async fn status_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Json<MobileStatus> {
    let ip = addr.ip().to_string();
    let blocked = state.blocked_ips.read().await.contains(&ip);
    let host = state.host.read().await;
    match host.as_ref() {
        Some(h) if h.active && h.web_enabled => {
            let authed = !blocked && extract_auth_cookie(&headers).as_deref() == Some(h.web_session_token.as_str());
            Json(MobileStatus {
                authed,
                blocked,
                computer_name: h.computer_name.clone(),
                smb_enabled: authed && h.smb_enabled,
                smb_host: if authed { h.ip.clone() } else { String::new() },
                smb_share: if authed { SMB_SHARE_NAME.to_string() } else { String::new() },
                smb_user: if authed { SMB_USER_NAME.to_string() } else { String::new() },
                smb_pass: if authed { h.smb_password.clone() } else { String::new() },
            })
        }
        _ => Json(MobileStatus {
            authed: false,
            blocked,
            computer_name: "BZShare".to_string(),
            smb_enabled: false,
            smb_host: String::new(),
            smb_share: String::new(),
            smb_user: String::new(),
            smb_pass: String::new(),
        }),
    }
}

#[derive(Deserialize)]
struct LoginReq {
    pin: String,
}

async fn login_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = addr.ip().to_string();
    if state.blocked_ips.read().await.contains(&ip) {
        return StatusCode::FORBIDDEN.into_response();
    }

    let token_opt = {
        let host = state.host.read().await;
        host.as_ref().and_then(|h| {
            if h.active && h.web_enabled && h.pin == req.pin.trim() {
                Some(h.web_session_token.clone())
            } else {
                None
            }
        })
    };

    if let Some(token) = token_opt {
        record_client_activity(&state, &ip, &headers, false, false).await;
        let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
        let cookie = format!("bz_auth={token}; Path=/; HttpOnly; SameSite=Lax");
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(header::SET_COOKIE, hv);
        }
        resp
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Invalid PIN." })),
        )
            .into_response()
    }
}

#[derive(Serialize)]
struct FileItem {
    name: String,
    is_dir: bool,
    size: u64,
    rel_path: String,
}

async fn list_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Vec<FileItem>>, StatusCode> {
    let root = check_access(&state, addr, &headers).await?;
    let rel = q.get("path").map(|s| s.as_str()).unwrap_or("");
    let target = resolve_jailed_path(&root, rel)?;
    if !target.is_dir() {
        return Err(StatusCode::NOT_FOUND);
    }

    let mut items = Vec::new();
    let mut rd = tokio::fs::read_dir(&target)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    while let Ok(Some(entry)) = rd.next_entry().await {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        if let Ok(meta) = entry.metadata().await {
            let is_dir = meta.is_dir();
            let size = if is_dir { 0 } else { meta.len() };
            let child_rel = if rel.trim_matches('/').is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel.trim_matches('/'), name)
            };
            items.push(FileItem {
                name,
                is_dir,
                size,
                rel_path: child_rel,
            });
        }
    }

    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(Json(items))
}

fn parse_http_range(range_header: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = range_header.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        Some((start, total - 1))
    } else {
        let start: u64 = start_s.parse().ok()?;
        if start >= total {
            return None;
        }
        let end = if end_s.is_empty() {
            total - 1
        } else {
            end_s.parse::<u64>().ok()?.min(total - 1)
        };
        if end < start {
            return None;
        }
        Some((start, end))
    }
}

fn unique_dest_path(dir: &Path, safe_name: &str) -> PathBuf {
    let initial = dir.join(safe_name);
    if !initial.exists() {
        return initial;
    }
    let p = Path::new(safe_name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(safe_name);
    let ext = p.extension().and_then(|s| s.to_str());
    for i in 1..=9999 {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({i}).{e}"),
            _ => format!("{stem} ({i})"),
        };
        let candidate = dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{}_{}", chrono::Local::now().timestamp(), safe_name))
}

async fn download_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, StatusCode> {
    let root = check_access(&state, addr, &headers).await?;
    let rel = q.get("path").map(|s| s.as_str()).unwrap_or("");
    let target = resolve_jailed_path(&root, rel)?;
    if !target.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }

    let mut file = tokio::fs::File::open(&target)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let meta = file
        .metadata()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let total = meta.len();
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.bin");
    let mime = mime_guess::from_path(&target).first_or_octet_stream();
    let encoded_name = utf8_percent_encode(fname, NON_ALPHANUMERIC).to_string();
    let ip = addr.ip().to_string();

    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, start, len) = if let Some(rh) = range_hdr {
        if let Some((s, e)) = parse_http_range(rh, total) {
            file.seek(SeekFrom::Start(s))
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            (StatusCode::PARTIAL_CONTENT, s, e - s + 1)
        } else {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                r.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            return Ok(r);
        }
    } else {
        (StatusCode::OK, 0, total)
    };

    if start == 0 {
        record_client_activity(&state, &ip, &headers, true, false).await;
    }

    let stream = ReaderStream::with_capacity(file.take(len), 512 * 1024);
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = status;
    let hdrs = resp.headers_mut();
    hdrs.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(mime.as_ref()) {
        hdrs.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        hdrs.insert(header::CONTENT_LENGTH, v);
    }
    if status == StatusCode::PARTIAL_CONTENT {
        let cr = format!("bytes {}-{}/{total}", start, start + len - 1);
        if let Ok(v) = HeaderValue::from_str(&cr) {
            hdrs.insert(header::CONTENT_RANGE, v);
        }
    }
    let is_inline = q.get("inline").map(|v| v == "1").unwrap_or(false);
    let disp_mode = if is_inline { "inline" } else { "attachment" };
    let disp = format!("{disp_mode}; filename*=UTF-8''{encoded_name}");
    if let Ok(v) = HeaderValue::from_str(&disp) {
        hdrs.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

async fn upload_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let root = check_access(&state, addr, &headers).await?;
    let rel = q.get("path").map(|s| s.as_str()).unwrap_or("");
    let dir_target = resolve_jailed_path(&root, rel)?;
    if !dir_target.is_dir() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut uploaded_count: u64 = 0;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        let raw_name = field
            .file_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("upload_{}", chrono::Local::now().timestamp()));
        let safe_name: String = Path::new(&raw_name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.bin")
            .chars()
            .filter(|c| !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
            .collect();
        if safe_name.is_empty() || safe_name == "." || safe_name == ".." {
            continue;
        }

        let dest = unique_dest_path(&dir_target, &safe_name);
        let raw_f = tokio::fs::File::create(&dest)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut f = tokio::io::BufWriter::with_capacity(512 * 1024, raw_f);
        while let Some(chunk) = field.chunk().await.map_err(|_| StatusCode::BAD_REQUEST)? {
            f.write_all(&chunk)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        }
        let _ = f.flush().await;
        uploaded_count += 1;
    }

    let ip = addr.ip().to_string();
    record_client_activity(&state, &ip, &headers, false, uploaded_count > 0).await;
    state
        .log("INFO", format!("Uploaded {uploaded_count} file(s) from {ip}"))
        .await;

    Ok(Json(serde_json::json!({ "ok": true, "uploaded": uploaded_count })))
}

#[derive(Deserialize)]
struct MkdirReq {
    path: String,
    name: String,
}

async fn mkdir_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<MkdirReq>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let root = check_access(&state, addr, &headers).await?;
    let safe_name: String = req
        .name
        .trim()
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();
    if safe_name.is_empty() || safe_name == "." || safe_name == ".." {
        return Err(StatusCode::BAD_REQUEST);
    }

    let dir_target = resolve_jailed_path(&root, &req.path)?;
    tokio::fs::create_dir_all(dir_target.join(safe_name))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct DeleteReq {
    path: String,
}

async fn delete_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DeleteReq>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let root = check_access(&state, addr, &headers).await?;
    let rel = req.path.trim_matches('/');
    if rel.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let target = resolve_jailed_path(&root, rel)?;
    let canon_root = std::fs::canonicalize(&root).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if target == canon_root {
        return Err(StatusCode::FORBIDDEN);
    }
    if target.is_dir() {
        tokio::fs::remove_dir_all(&target)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    } else if target.is_file() {
        tokio::fs::remove_file(&target)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    } else {
        return Err(StatusCode::NOT_FOUND);
    }
    state
        .log("INFO", format!("Deleted '{}' via web from {}", rel, addr.ip()))
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn download_zip_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, StatusCode> {
    let root = check_access(&state, addr, &headers).await?;
    let rel = q.get("path").map(|s| s.as_str()).unwrap_or("");
    let target = resolve_jailed_path(&root, rel)?;
    if !target.is_dir() {
        return Err(StatusCode::NOT_FOUND);
    }

    let folder_name = if rel.trim_matches('/').is_empty() {
        "BZShare".to_string()
    } else {
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("folder")
            .to_string()
    };
    let zip_filename = format!("{folder_name}.zip");
    let encoded_name = utf8_percent_encode(&zip_filename, NON_ALPHANUMERIC).to_string();

    let ip = addr.ip().to_string();
    record_client_activity(&state, &ip, &headers, true, false).await;
    state
        .log("INFO", format!("Streaming folder ZIP '{}' to {}", folder_name, ip))
        .await;

    let pipe = crate::zip_dir::stream_folder_zip(target);
    let stream = ReaderStream::with_capacity(pipe, 512 * 1024);
    let body = Body::from_stream(stream);

    let mut resp = Response::new(body);
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    let is_inline = q.get("inline").map(|v| v == "1").unwrap_or(false);
    let disp_mode = if is_inline { "inline" } else { "attachment" };
    let disp = format!("{disp_mode}; filename*=UTF-8''{encoded_name}");
    if let Ok(v) = HeaderValue::from_str(&disp) {
        hdrs.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}







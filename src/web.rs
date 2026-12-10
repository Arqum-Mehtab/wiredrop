use crate::network::{
    is_apipa_ipv4, probe_peer_reachability, refresh_network_status, resolve_peer_address_input,
    trigger_windows_autofix,
};
use crate::power::{check_lid_close_sleeps_on_ac, set_ac_lid_do_nothing, KeepAwakeGuard};
use crate::protocol::{
    ActiveTransferState, AppState, AutoAcceptMode, ConflictMode, FavoritePeer, IncomingDecision,
    ManifestFile, NetworkInterfaceInfo, PayloadKind, PeerInfo, PendingIncomingInfo,
    QueuedFolderItem, ReceivedClip, SharedFolder, TransferDecision, TransferDirection,
    TransferHeader, TransferPhase, TransferResult, DUPLEX_BUFFER_SIZE, IO_BUFFER_SIZE,
    generate_id, now_unix_ms,
};
use crate::transfer::{
    bind_reusable_tcp_listener, configure_tcp_keepalive, part_path_for, preflight_folder_with_peer,
    read_json_frame, sanitize_relative_path, scan_folder_sync, send_folder_to_peer,
    send_text_to_peer, to_windows_long_path, write_chunked_tar_from_duplex_throttled,
    write_folder_tar_sync, write_json_frame, write_session_end,
};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_core::Stream;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::convert::Infallible;
use std::io::{self, BufWriter, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tar::{Builder, EntryType, Header};
use tokio::io::{AsyncWriteExt, BufWriter as AsyncBufWriter};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_util::io::{ReaderStream, SyncIoBridge};
use tower_http::cors::CorsLayer;

const INDEX_HTML: &str = include_str!("ui/index.html");
const FIGTREE_WOFF2: &[u8] = include_bytes!("ui/fonts/figtree-latin-wght-normal.woff2");
const JETBRAINS_MONO_WOFF2: &[u8] =
    include_bytes!("ui/fonts/jetbrains-mono-latin-wght-normal.woff2");

const RFC5987_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Clone)]
struct WebServerCtx {
    state: Arc<AppState>,
    is_remote_client: bool,
}

struct MpscStream<T> {
    rx: mpsc::Receiver<T>,
    _guard: Option<SseClientGuard>,
}

impl<T> Stream for MpscStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct SseClientGuard(Arc<AppState>);

impl Drop for SseClientGuard {
    fn drop(&mut self) {
        let prev = self.0.sse_clients.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.0.ever_had_ui_client.load(Ordering::SeqCst) {
            let st = Arc::clone(&self.0);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                if st.sse_clients.load(Ordering::SeqCst) == 0
                    && st.active_transfers.read().await.is_empty()
                    && st.send_queue.lock().await.is_empty()
                    && st.pending_incoming.lock().await.is_empty()
                {
                    let _ = st.shutdown_tx.send(true);
                }
            });
        }
    }
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

fn extract_wd_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(tok) = trimmed.strip_prefix("wd_session=") {
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    None
}

async fn is_mode_a_authenticated(state: &AppState, headers: &HeaderMap) -> bool {
    let has_pin = state.pin_hash.read().await.is_some();
    if !has_pin {
        return true;
    }
    let Some(tok) = extract_wd_session_cookie(headers) else {
        return false;
    };
    let sessions = state.mode_a_sessions.read().await;
    sessions.contains(&tok)
}

async fn require_mode_a_auth(ctx: &WebServerCtx, headers: &HeaderMap) -> Result<(), Response> {
    if is_mode_a_authenticated(&ctx.state, headers).await {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "PIN authentication required",
                "pin_required": true
            })),
        )
            .into_response())
    }
}

async fn promote_part_file_async(long_part: &Path, long_target: &Path) -> io::Result<()> {
    if let Ok(existing) = tokio::fs::metadata(long_target).await {
        let mut perms = existing.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = tokio::fs::set_permissions(long_target, perms).await;
        }
    }
    if tokio::fs::rename(long_part, long_target).await.is_err() {
        let _ = tokio::fs::remove_file(long_target).await;
        tokio::fs::rename(long_part, long_target).await?;
    }
    Ok(())
}

pub fn build_local_router(state: Arc<AppState>) -> Router {
    let ctx = WebServerCtx {
        state,
        is_remote_client: false,
    };

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/figtree.woff2", get(serve_figtree_font))
        .route("/assets/jetbrains-mono.woff2", get(serve_jetbrains_mono_font))
        .route("/api/info", get(get_info))
        .route("/api/state", get(get_state))
        .route("/api/incoming", get(get_incoming))
        .route("/api/events", get(sse_events))
        .route("/api/interfaces", get(get_interfaces))
        .route("/api/interfaces/select", post(post_select_interface))
        .route("/api/network/refresh", post(post_network_refresh))
        .route("/api/network/autofix", post(post_network_autofix))
        .route("/api/network/bind-mode-a", post(post_bind_mode_a))
        .route("/api/power/lid-do-nothing", post(post_lid_do_nothing))
        .route("/api/settings", post(post_settings))
        .route("/api/pick-folder", post(post_pick_folder))
        .route("/api/pick-folders", post(post_pick_folders))
        .route("/api/pick-files", post(post_pick_files))
        .route("/api/open-folder", post(post_open_folder))
        .route("/api/fs/list", get(get_fs_list))
        .route("/api/shares", get(get_shares).post(post_add_share))
        .route("/api/shares/{id}", delete(delete_share))
        .route("/api/peers/manual", post(post_manual_peer))
        .route("/api/peers/probe", post(post_probe_peer))
        .route("/api/peers/{id}", delete(delete_peer))
        .route("/api/favorites/toggle", post(post_toggle_favorite))
        .route("/api/queue", get(get_queue))
        .route("/api/queue/add", post(post_queue_add))
        .route("/api/queue/{id}", delete(delete_queue_item))
        .route("/api/queue/{id}/move", post(post_queue_move))
        .route("/api/transfer/send", post(post_send_transfer))
        .route("/api/transfer/send-text", post(post_send_text))
        .route("/api/transfer/preflight", post(post_transfer_preflight))
        .route("/api/transfer/retry", post(post_transfer_retry))
        .route("/api/transfer/pause", post(post_transfer_pause))
        .route("/api/transfer/resume", post(post_transfer_resume))
        .route(
            "/api/transfer/drop-upload",
            post(post_drop_upload).layer(DefaultBodyLimit::disable()),
        )
        .route("/api/transfer/cancel", post(post_cancel_transfer))
        .route("/api/transfer/respond", post(post_respond_transfer))
        .route("/api/clips/{id}", delete(delete_clip))
        .route("/api/clips/clear", post(post_clear_clips))
        .route("/api/ui/stage-paths", post(post_stage_paths))
        .route("/api/ui/clear-staged", post(post_clear_staged))
        .route(
            "/api/shell/context-menu",
            get(get_shell_context_menu).post(post_shell_context_menu),
        )
        .route("/api/storage/cleanup-parts", post(post_cleanup_parts))
        .route("/api/diagnostics", get(get_diagnostics))
        .route("/api/shutdown", post(post_shutdown))
        .route("/api/mode-a/auth", post(post_mode_a_auth))
        .route("/api/mode-a/qr.svg", get(get_mode_a_qr_svg))
        .route("/api/mode-a/text", post(post_mode_a_text))
        .route("/api/mode-a/shares", get(get_mode_a_shares))
        .route("/api/mode-a/browse", get(get_mode_a_browse))
        .route("/api/mode-a/download", get(get_mode_a_download))
        .route(
            "/api/mode-a/upload",
            post(post_mode_a_upload).layer(DefaultBodyLimit::disable()),
        )
        .layer(CorsLayer::permissive())
        .with_state(ctx)
}

pub fn build_mode_a_router(state: Arc<AppState>) -> Router {
    let ctx = WebServerCtx {
        state,
        is_remote_client: true,
    };

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/figtree.woff2", get(serve_figtree_font))
        .route("/assets/jetbrains-mono.woff2", get(serve_jetbrains_mono_font))
        .route("/api/info", get(get_info))
        .route("/api/mode-a/auth", post(post_mode_a_auth))
        .route("/api/mode-a/qr.svg", get(get_mode_a_qr_svg))
        .route("/api/mode-a/text", post(post_mode_a_text))
        .route("/api/mode-a/shares", get(get_mode_a_shares))
        .route("/api/mode-a/browse", get(get_mode_a_browse))
        .route("/api/mode-a/download", get(get_mode_a_download))
        .route(
            "/api/mode-a/upload",
            post(post_mode_a_upload).layer(DefaultBodyLimit::disable()),
        )
        .layer(CorsLayer::permissive())
        .with_state(ctx)
}

pub async fn run_mode_a_server(state: Arc<AppState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut rebind_rx = state.mode_a_rebind_tx.subscribe();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let target_ip_str = rebind_rx.borrow().clone();
        let bind_ip: IpAddr = target_ip_str
            .parse()
            .unwrap_or_else(|_| IpAddr::from([0, 0, 0, 0]));
        let addr = SocketAddr::new(bind_ip, state.mode_a_port);

        let listener = match bind_reusable_tcp_listener(addr) {
            Ok(l) => l,
            Err(e) => {
                if !bind_ip.is_unspecified() {
                    let fallback = SocketAddr::from(([0, 0, 0, 0], state.mode_a_port));
                    eprintln!(
                        "Mode A bind on {addr} failed ({e}); falling back to {fallback}"
                    );
                    match bind_reusable_tcp_listener(fallback) {
                        Ok(l) => l,
                        Err(e2) => {
                            eprintln!("Mode A HTTP server failed on {fallback}: {e2}");
                            tokio::select! {
                                _ = shutdown_rx.changed() => break,
                                _ = rebind_rx.changed() => continue,
                                _ = tokio::time::sleep(Duration::from_secs(3)) => continue,
                            }
                        }
                    }
                } else {
                    eprintln!("Mode A HTTP server failed on {addr}: {e}");
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = rebind_rx.changed() => continue,
                        _ = tokio::time::sleep(Duration::from_secs(3)) => continue,
                    }
                }
            }
        };

        let router = build_mode_a_router(Arc::clone(&state));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let server_fut = axum::serve(listener, router).with_graceful_shutdown(async move {
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                if stop_rx.changed().await.is_err() {
                    break;
                }
            }
        });

        let mut server_task = tokio::spawn(async move {
            let _ = server_fut.await;
        });

        tokio::select! {
            _ = shutdown_rx.changed() => {
                let _ = stop_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut server_task).await;
                break;
            }
            _ = rebind_rx.changed() => {
                let _ = stop_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut server_task).await;
                continue;
            }
            _ = &mut server_task => {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_figtree_font() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        FIGTREE_WOFF2,
    )
        .into_response()
}

async fn serve_jetbrains_mono_font() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        JETBRAINS_MONO_WOFF2,
    )
        .into_response()
}

#[derive(Serialize)]
struct InfoResponse {
    is_remote_client: bool,
    hostname: String,
    instance_id: String,
    local_port: u16,
    mode_a_port: u16,
    mode_b_port: u16,
    receive_folder_name: String,
    pin_enabled: bool,
    authenticated: bool,
    short_code: Option<String>,
}

async fn get_info(
    State(ctx): State<WebServerCtx>,
    headers: HeaderMap,
) -> Json<InfoResponse> {
    let receive_dir = ctx.state.receive_dir.read().await.clone();
    let receive_folder_name = receive_dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "WireDrop".to_string());
    let pin_enabled = ctx.state.pin_hash.read().await.is_some();
    let authenticated = is_mode_a_authenticated(&ctx.state, &headers).await;
    let short_code = ctx.state.network_status.read().await.short_code.clone();

    Json(InfoResponse {
        is_remote_client: ctx.is_remote_client,
        hostname: ctx.state.hostname.clone(),
        instance_id: ctx.state.instance_id.clone(),
        local_port: ctx.state.local_ui_port.load(Ordering::Relaxed),
        mode_a_port: ctx.state.mode_a_port,
        mode_b_port: ctx.state.mode_b_port,
        receive_folder_name,
        pin_enabled,
        authenticated,
        short_code,
    })
}

async fn get_state(State(ctx): State<WebServerCtx>) -> Json<crate::protocol::TelemetrySnapshot> {
    Json(ctx.state.telemetry_snapshot().await)
}

async fn get_incoming(State(ctx): State<WebServerCtx>) -> Json<Vec<PendingIncomingInfo>> {
    let guard = ctx.state.pending_incoming.lock().await;
    let mut list: Vec<PendingIncomingInfo> = guard.values().map(|e| e.info.clone()).collect();
    list.sort_by_key(|p| p.received_at_unix_ms);
    Json(list)
}

#[derive(Serialize)]
struct InterfacesResponse {
    selected_ip: Option<String>,
    preferred_ip: Option<String>,
    interfaces: Vec<NetworkInterfaceInfo>,
}

async fn get_interfaces(State(ctx): State<WebServerCtx>) -> Json<InterfacesResponse> {
    let status = refresh_network_status(&ctx.state, true).await;
    Json(InterfacesResponse {
        selected_ip: status.selected_ip,
        preferred_ip: status.preferred_ip,
        interfaces: status.interfaces,
    })
}

#[derive(Deserialize)]
struct SelectInterfaceRequest {
    ip: Option<String>,
}

async fn post_select_interface(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<SelectInterfaceRequest>,
) -> Json<crate::protocol::NetworkStatus> {
    let cleaned = req
        .ip
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    {
        let mut guard = ctx.state.preferred_interface_ip.write().await;
        *guard = cleaned;
    }
    crate::storage::save_config(&ctx.state).await;
    let status = refresh_network_status(&ctx.state, true).await;
    ctx.state.notify_ui();
    Json(status)
}

async fn sse_events(
    State(ctx): State<WebServerCtx>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(4);
    let state = Arc::clone(&ctx.state);
    state.ever_had_ui_client.store(true, Ordering::SeqCst);
    state.sse_clients.fetch_add(1, Ordering::SeqCst);
    let guard = SseClientGuard(Arc::clone(&state));
    let mut shutdown_rx = state.shutdown_tx.subscribe();

    tokio::spawn(async move {
        loop {
            let snap = state.telemetry_snapshot().await;
            let active = !snap.active_transfers.is_empty()
                || !snap.pending_incoming.is_empty()
                || !snap.queue.is_empty();
            if let Ok(json) = serde_json::to_string(&snap) {
                if tx.send(Ok(Event::default().data(json))).await.is_err() {
                    break;
                }
            }

            let wait_ms = if active { 250 } else { 1500 };
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = state.ui_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
            }
        }
    });

    Sse::new(MpscStream {
        rx,
        _guard: Some(guard),
    })
    .keep_alive(KeepAlive::default())
}

async fn post_network_refresh(
    State(ctx): State<WebServerCtx>,
) -> Json<crate::protocol::NetworkStatus> {
    Json(refresh_network_status(&ctx.state, true).await)
}

async fn post_network_autofix(State(ctx): State<WebServerCtx>) -> Response {
    match trigger_windows_autofix(&ctx.state).await {
        Ok(status) => Json(status).into_response(),
        Err(err) => api_error(StatusCode::BAD_REQUEST, err),
    }
}

async fn post_lid_do_nothing(State(ctx): State<WebServerCtx>) -> Response {
    let res = tokio::task::spawn_blocking(set_ac_lid_do_nothing).await;
    match res {
        Ok(Ok(())) => {
            let sleeps = tokio::task::spawn_blocking(check_lid_close_sleeps_on_ac)
                .await
                .unwrap_or(false);
            ctx.state.lid_close_sleeps.store(sleeps, Ordering::Relaxed);
            Json(serde_json::json!({ "ok": true, "lid_close_sleeps": sleeps })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct BindModeARequest {
    bind_all: bool,
}

async fn post_bind_mode_a(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<BindModeARequest>,
) -> Json<crate::protocol::NetworkStatus> {
    ctx.state
        .bind_all_mode_a
        .store(req.bind_all, Ordering::Relaxed);
    crate::storage::save_config(&ctx.state).await;
    let status = refresh_network_status(&ctx.state, false).await;
    ctx.state.notify_ui();
    Json(status)
}

#[derive(Deserialize)]
struct SettingsRequest {
    receive_dir: Option<String>,
    auto_accept: Option<bool>,
    auto_accept_mode: Option<AutoAcceptMode>,
    default_conflict_mode: Option<ConflictMode>,
    pin: Option<String>,
    bandwidth_limit_mbps: Option<u64>,
    enable_zstd: Option<bool>,
    verify_blake3: Option<bool>,
    ignore_os_junk: Option<bool>,
    skip_locked_files: Option<bool>,
    sound_enabled: Option<bool>,
}

async fn post_settings(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<SettingsRequest>,
) -> Response {
    if let Some(dir_str) = req.receive_dir {
        let trimmed = dir_str.trim();
        if trimmed.is_empty() {
            return api_error(StatusCode::BAD_REQUEST, "Destination folder cannot be empty");
        }
        let path = PathBuf::from(trimmed);
        let long_path = to_windows_long_path(&path);
        if let Err(e) = tokio::fs::create_dir_all(&long_path).await {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Cannot access or create folder '{trimmed}': {e}"),
            );
        }
        let mut guard = ctx.state.receive_dir.write().await;
        *guard = path;
    }

    if let Some(auto) = req.auto_accept {
        ctx.state.auto_accept.store(auto, Ordering::Relaxed);
        if req.auto_accept_mode.is_none() {
            let mut mode = ctx.state.auto_accept_mode.write().await;
            *mode = if auto {
                AutoAcceptMode::AllWired
            } else {
                AutoAcceptMode::Ask
            };
        }
    }
    if let Some(mode_val) = req.auto_accept_mode {
        let mut guard = ctx.state.auto_accept_mode.write().await;
        *guard = mode_val;
        ctx.state.auto_accept.store(
            matches!(mode_val, AutoAcceptMode::AllWired),
            Ordering::Relaxed,
        );
    }
    if let Some(cm) = req.default_conflict_mode {
        let mut guard = ctx.state.default_conflict_mode.write().await;
        *guard = cm;
    }
    if let Some(pin_raw) = req.pin {
        let trimmed = pin_raw.trim();
        let mut guard = ctx.state.pin_hash.write().await;
        if trimmed.is_empty() {
            *guard = None;
            ctx.state.mode_a_sessions.write().await.clear();
        } else {
            *guard = Some(crate::storage::hash_pin(trimmed));
            ctx.state.mode_a_sessions.write().await.clear();
        }
    }
    if let Some(bw) = req.bandwidth_limit_mbps {
        ctx.state.bandwidth_limit_mbps.store(bw, Ordering::Relaxed);
    }
    if let Some(z) = req.enable_zstd {
        ctx.state.enable_zstd.store(z, Ordering::Relaxed);
    }
    if let Some(b) = req.verify_blake3 {
        ctx.state.verify_blake3.store(b, Ordering::Relaxed);
    }
    if let Some(j) = req.ignore_os_junk {
        ctx.state.ignore_os_junk.store(j, Ordering::Relaxed);
    }
    if let Some(s) = req.skip_locked_files {
        ctx.state.skip_locked_files.store(s, Ordering::Relaxed);
    }
    if let Some(snd) = req.sound_enabled {
        ctx.state.sound_enabled.store(snd, Ordering::Relaxed);
    }

    crate::storage::save_config(&ctx.state).await;
    ctx.state.notify_ui();
    Json(ctx.state.telemetry_snapshot().await).into_response()
}

#[derive(Deserialize)]
struct PickFolderQuery {
    title: Option<String>,
}

#[derive(Serialize)]
struct PickFolderResponse {
    cancelled: bool,
    path: Option<String>,
}

#[derive(Serialize)]
struct PickFoldersResponse {
    cancelled: bool,
    paths: Vec<String>,
}

async fn post_pick_folder(Query(q): Query<PickFolderQuery>) -> Response {
    let title = q.title.unwrap_or_else(|| "Select Folder".to_string());

    let res = tokio::task::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .pick_folder()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await;

    match res {
        Ok(Some(path)) => Json(PickFolderResponse {
            cancelled: false,
            path: Some(path),
        })
        .into_response(),
        Ok(None) => Json(PickFolderResponse {
            cancelled: true,
            path: None,
        })
        .into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_pick_folders(Query(q): Query<PickFolderQuery>) -> Response {
    let title = q
        .title
        .unwrap_or_else(|| "Select Folders to Send".to_string());

    let res = tokio::task::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .pick_folders()
            .map(|list| {
                list.into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            })
    })
    .await;

    match res {
        Ok(Some(paths)) if !paths.is_empty() => Json(PickFoldersResponse {
            cancelled: false,
            paths,
        })
        .into_response(),
        Ok(_) => Json(PickFoldersResponse {
            cancelled: true,
            paths: Vec::new(),
        })
        .into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_pick_files(Query(q): Query<PickFolderQuery>) -> Response {
    let title = q
        .title
        .unwrap_or_else(|| "Select Files to Send".to_string());

    let res = tokio::task::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .pick_files()
            .map(|list| {
                list.into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            })
    })
    .await;

    match res {
        Ok(Some(paths)) if !paths.is_empty() => Json(PickFoldersResponse {
            cancelled: false,
            paths,
        })
        .into_response(),
        Ok(_) => Json(PickFoldersResponse {
            cancelled: true,
            paths: Vec::new(),
        })
        .into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct OpenFolderRequest {
    folder_name: Option<String>,
}

async fn post_open_folder(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<OpenFolderRequest>,
) -> Response {
    let base = ctx.state.receive_dir.read().await.clone();
    let target = match req.folder_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            if let Ok(rel) = sanitize_relative_path(name) {
                let candidate = base.join(rel);
                if candidate.exists() {
                    candidate
                } else {
                    base.clone()
                }
            } else {
                base.clone()
            }
        }
        None => base.clone(),
    };

    let _ = tokio::fs::create_dir_all(to_windows_long_path(&target)).await;

    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(&target)
            .spawn();
    }

    Json(serde_json::json!({ "opened": target.to_string_lossy() })).into_response()
}

#[derive(Deserialize)]
struct FsListQuery {
    path: Option<String>,
}

#[derive(Serialize)]
struct FsEntryItem {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
}

#[derive(Serialize)]
struct FsListResponse {
    current_path: String,
    parent_path: Option<String>,
    entries: Vec<FsEntryItem>,
}

async fn get_fs_list(Query(q): Query<FsListQuery>) -> Response {
    let target = q.path.unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || list_local_fs_sync(&target)).await;
    match res {
        Ok(Ok(data)) => Json(data).into_response(),
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn list_local_fs_sync(raw_path: &str) -> Result<FsListResponse, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        let mut drives = Vec::new();
        #[cfg(windows)]
        {
            for letter in b'A'..=b'Z' {
                let root = format!("{}:\\", letter as char);
                if Path::new(&root).exists() {
                    drives.push(FsEntryItem {
                        name: format!("Drive ({}:)", letter as char),
                        path: root,
                        is_dir: true,
                        size: 0,
                    });
                }
            }
        }
        #[cfg(not(windows))]
        {
            drives.push(FsEntryItem {
                name: "/".to_string(),
                path: "/".to_string(),
                is_dir: true,
                size: 0,
            });
        }
        return Ok(FsListResponse {
            current_path: String::new(),
            parent_path: None,
            entries: drives,
        });
    }

    let path = PathBuf::from(trimmed);
    let long_path = to_windows_long_path(&path);
    let read_dir = std::fs::read_dir(&long_path)
        .map_err(|e| format!("Cannot open '{trimmed}': {e}"))?;

    let mut entries = Vec::new();
    for item in read_dir.flatten() {
        let p = item.path();
        let md = match std::fs::symlink_metadata(to_windows_long_path(&p)) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.file_type().is_symlink() || !md.is_dir() {
            continue;
        }
        let name = item.file_name().to_string_lossy().into_owned();
        entries.push(FsEntryItem {
            name,
            path: p.to_string_lossy().into_owned(),
            is_dir: true,
            size: 0,
        });
    }

    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    let parent_path = path
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|p| !p.is_empty());

    Ok(FsListResponse {
        current_path: path.to_string_lossy().into_owned(),
        parent_path,
        entries,
    })
}

async fn get_shares(State(ctx): State<WebServerCtx>) -> Json<Vec<SharedFolder>> {
    Json(ctx.state.shared_folders.read().await.clone())
}

#[derive(Deserialize)]
struct AddShareRequest {
    path: String,
}

async fn post_add_share(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<AddShareRequest>,
) -> Response {
    let trimmed = req.path.trim();
    if trimmed.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "Folder path cannot be empty");
    }
    let path_buf = PathBuf::from(trimmed);
    let long_path = to_windows_long_path(&path_buf);

    let md = match tokio::fs::metadata(&long_path).await {
        Ok(m) => m,
        Err(e) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Path does not exist or cannot be read: {e}"),
            )
        }
    };
    if !md.is_dir() && !md.is_file() {
        return api_error(StatusCode::BAD_REQUEST, "Selected path is not a file or folder");
    }

    let name = path_buf
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| trimmed.to_string());

    {
        let existing = ctx.state.shared_folders.read().await;
        if let Some(found) = existing.iter().find(|s| s.path.eq_ignore_ascii_case(trimmed)) {
            return Json(found.clone()).into_response();
        }
    }

    let share_id = generate_id("share");
    let share = SharedFolder {
        id: share_id.clone(),
        name,
        path: path_buf.to_string_lossy().into_owned(),
        total_files: 0,
        total_bytes: 0,
        scanning: true,
    };

    {
        let mut shares = ctx.state.shared_folders.write().await;
        shares.push(share.clone());
    }

    let state_clone = Arc::clone(&ctx.state);
    let id_clone = share_id.clone();
    tokio::spawn(async move {
        let scan_res = tokio::task::spawn_blocking(move || scan_folder_sync(&path_buf)).await;
        let mut shares = state_clone.shared_folders.write().await;
        if let Some(entry) = shares.iter_mut().find(|s| s.id == id_clone) {
            entry.scanning = false;
            if let Ok(Ok(stats)) = scan_res {
                entry.total_files = stats.total_files;
                entry.total_bytes = stats.total_bytes;
            }
        }
        drop(shares);
        state_clone.notify_ui();
    });

    ctx.state.notify_ui();
    Json(share).into_response()
}

async fn delete_share(
    State(ctx): State<WebServerCtx>,
    AxumPath(id): AxumPath<String>,
) -> Json<Vec<SharedFolder>> {
    let mut shares = ctx.state.shared_folders.write().await;
    shares.retain(|s| s.id != id);
    let out = shares.clone();
    drop(shares);
    ctx.state.notify_ui();
    Json(out)
}

#[derive(Deserialize)]
struct ManualPeerRequest {
    ip: String,
    hostname: Option<String>,
    port: Option<u16>,
}

async fn post_manual_peer(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<ManualPeerRequest>,
) -> Response {
    let local_ip = ctx.state.network_status.read().await.selected_ip.clone();
    let parsed_ip = match resolve_peer_address_input(&req.ip, local_ip.as_deref()) {
        Ok(ip) => ip,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    let peer_id = format!("manual:{parsed_ip}");
    let hostname = req
        .hostname
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Peer ({parsed_ip})"));
    let is_favorite = ctx
        .state
        .favorites
        .read()
        .await
        .iter()
        .any(|f| f.hostname.eq_ignore_ascii_case(&hostname));

    let peer = PeerInfo {
        instance_id: peer_id.clone(),
        hostname,
        ip: parsed_ip.to_string(),
        tcp_port: req.port.unwrap_or(ctx.state.mode_b_port),
        http_port: ctx.state.mode_a_port,
        interface_name: if is_apipa_ipv4(parsed_ip) {
            "Direct Wire".to_string()
        } else {
            "Manual IP".to_string()
        },
        is_apipa: is_apipa_ipv4(parsed_ip),
        auto_accept: false,
        manual: true,
        last_seen_unix_ms: now_unix_ms(),
        link_speed_label: None,
        link_speed_bps: None,
        pin_enabled: false,
        is_favorite,
    };
    {
        let mut peers = ctx.state.peers.write().await;
        peers.insert(peer_id, peer.clone());
    }
    ctx.state.notify_ui();
    Json(peer).into_response()
}

async fn delete_peer(
    State(ctx): State<WebServerCtx>,
    AxumPath(id): AxumPath<String>,
) -> StatusCode {
    let mut peers = ctx.state.peers.write().await;
    peers.remove(&id);
    ctx.state.notify_ui();
    StatusCode::NO_CONTENT
}

// =============================================================================
// Multi-Folder Persistent Queue Endpoints
// =============================================================================

async fn get_queue(State(ctx): State<WebServerCtx>) -> Json<Vec<QueuedFolderItem>> {
    Json(ctx.state.send_queue.lock().await.clone())
}

#[derive(Deserialize)]
struct QueueAddRequest {
    peer_id: Option<String>,
    peer_ids: Option<Vec<String>>,
    folder_paths: Vec<String>,
    conflict_mode: Option<ConflictMode>,
    pin: Option<String>,
    use_zstd: Option<bool>,
    verify_blake3: Option<bool>,
}

async fn post_queue_add(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<QueueAddRequest>,
) -> Response {
    let mut target_ids: Vec<String> = req.peer_ids.unwrap_or_default();
    if let Some(single) = req.peer_id {
        if !single.trim().is_empty() && !target_ids.contains(&single) {
            target_ids.push(single);
        }
    }
    if target_ids.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "No recipient peer selected");
    }
    if req.folder_paths.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "No folders specified");
    }

    let resolved_peers: Vec<PeerInfo> = {
        let peers = ctx.state.peers.read().await;
        target_ids
            .iter()
            .filter_map(|id| peers.get(id).cloned())
            .collect()
    };
    if resolved_peers.is_empty() {
        return api_error(StatusCode::NOT_FOUND, "Selected peer is no longer available");
    }

    let default_cm = *ctx.state.default_conflict_mode.read().await;
    let conflict_mode = req.conflict_mode.unwrap_or(default_cm);
    let use_zstd = req
        .use_zstd
        .unwrap_or_else(|| ctx.state.enable_zstd.load(Ordering::Relaxed));
    let verify_blake3 = req
        .verify_blake3
        .unwrap_or_else(|| ctx.state.verify_blake3.load(Ordering::Relaxed));

    let mut scanned_paths: Vec<(PathBuf, String, u64, u64)> = Vec::new();
    for raw in req.folder_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let folder_path = PathBuf::from(trimmed);
        if !to_windows_long_path(&folder_path).exists() {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Folder does not exist: {trimmed}"),
            );
        }
        let folder_name = folder_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Folder".to_string());

        let scan_p = folder_path.clone();
        let stats = tokio::task::spawn_blocking(move || scan_folder_sync(&scan_p))
            .await
            .ok()
            .and_then(|r| r.ok());
        scanned_paths.push((
            folder_path,
            folder_name,
            stats.as_ref().map(|s| s.total_files).unwrap_or(0),
            stats.as_ref().map(|s| s.total_bytes).unwrap_or(0),
        ));
    }

    let mut added = Vec::new();
    for peer in resolved_peers {
        let peer_label = format!("{} ({})", peer.hostname, peer.ip);
        for (folder_path, folder_name, total_files, total_bytes) in &scanned_paths {
            added.push(QueuedFolderItem {
                id: generate_id("q"),
                peer_id: peer.instance_id.clone(),
                peer_label: peer_label.clone(),
                peer_ip: peer.ip.clone(),
                peer_port: peer.tcp_port,
                folder_path: folder_path.to_string_lossy().into_owned(),
                folder_name: folder_name.clone(),
                total_files: *total_files,
                total_bytes: *total_bytes,
                conflict_mode,
                resume_token: generate_id("res"),
                pin: req.pin.clone(),
                use_zstd,
                verify_blake3,
                added_at_unix_ms: now_unix_ms(),
            });
        }
    }

    let count = added.len();
    {
        let mut q = ctx.state.send_queue.lock().await;
        q.extend(added);
    }
    ctx.state.queue_paused.store(false, Ordering::Release);
    crate::storage::save_queue(&ctx.state).await;
    ctx.state.queue_notify.notify_one();
    ctx.state.notify_ui();

    Json(serde_json::json!({ "queued": count })).into_response()
}

async fn delete_queue_item(
    State(ctx): State<WebServerCtx>,
    AxumPath(id): AxumPath<String>,
) -> Json<Vec<QueuedFolderItem>> {
    let mut q = ctx.state.send_queue.lock().await;
    q.retain(|item| item.id != id);
    let out = q.clone();
    drop(q);
    crate::storage::save_queue(&ctx.state).await;
    ctx.state.notify_ui();
    Json(out)
}

#[derive(Deserialize)]
struct QueueMoveRequest {
    delta: i32,
}

async fn post_queue_move(
    State(ctx): State<WebServerCtx>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<QueueMoveRequest>,
) -> Json<Vec<QueuedFolderItem>> {
    let out = {
        let mut q = ctx.state.send_queue.lock().await;
        if let Some(pos) = q.iter().position(|item| item.id == id) {
            let new_pos = (pos as isize + req.delta as isize)
                .clamp(0, q.len().saturating_sub(1) as isize) as usize;
            if new_pos != pos {
                let item = q.remove(pos);
                q.insert(new_pos, item);
            }
        }
        q.clone()
    };
    crate::storage::save_queue(&ctx.state).await;
    ctx.state.notify_ui();
    Json(out)
}

#[derive(Deserialize)]
struct SendTransferRequest {
    peer_id: String,
    folder_path: String,
    conflict_mode: Option<ConflictMode>,
}

async fn post_send_transfer(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<SendTransferRequest>,
) -> Response {
    let peer = {
        let peers = ctx.state.peers.read().await;
        peers.get(&req.peer_id).cloned()
    };
    let Some(peer) = peer else {
        return api_error(StatusCode::NOT_FOUND, "Selected peer is no longer available");
    };

    let folder_path = PathBuf::from(req.folder_path.trim());
    if !to_windows_long_path(&folder_path).exists() {
        return api_error(StatusCode::BAD_REQUEST, "Selected source folder does not exist");
    }

    let Ok(ip) = peer.ip.parse::<IpAddr>() else {
        return api_error(StatusCode::BAD_REQUEST, "Peer IP address is invalid");
    };

    let peer_addr = SocketAddr::new(ip, peer.tcp_port);
    let peer_label = format!("{} ({})", peer.hostname, peer.ip);
    let conflict_mode = req.conflict_mode.unwrap_or_default();
    let state_clone = Arc::clone(&ctx.state);

    tokio::spawn(async move {
        let _ = send_folder_to_peer(
            state_clone,
            peer_addr,
            peer_label,
            folder_path,
            conflict_mode,
        )
        .await;
    });

    Json(serde_json::json!({ "started": true })).into_response()
}

// =============================================================================
// Direct Explorer Drag-and-Drop Relay onto a Peer (Zero Temp Disk)
// =============================================================================

#[derive(Deserialize)]
struct DropUploadQuery {
    peer_id: String,
    folder_name: Option<String>,
    total_bytes: Option<u64>,
    total_files: Option<u64>,
    conflict_mode: Option<ConflictMode>,
    resume_token: Option<String>,
    pin: Option<String>,
}

struct DropTarEntry {
    rel_path: String,
    size: u64,
    chunks: mpsc::Receiver<Result<Bytes, String>>,
}

struct ChannelChunkReader {
    rx: mpsc::Receiver<Result<Bytes, String>>,
    current: Bytes,
    offset: usize,
    transfer: Arc<ActiveTransferState>,
}

impl Read for ChannelChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.transfer.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Transfer cancelled",
            ));
        }
        while self.offset >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(Err(e)) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, e));
                }
                None => return Ok(0),
            }
        }
        let avail = &self.current[self.offset..];
        let to_copy = avail.len().min(buf.len());
        buf[..to_copy].copy_from_slice(&avail[..to_copy]);
        self.offset += to_copy;
        self.transfer.add_bytes(to_copy as u64);
        Ok(to_copy)
    }
}

async fn post_drop_upload(
    State(ctx): State<WebServerCtx>,
    Query(q): Query<DropUploadQuery>,
    mut multipart: Multipart,
) -> Response {
    let peer = {
        let peers = ctx.state.peers.read().await;
        peers.get(&q.peer_id).cloned()
    };
    let Some(peer) = peer else {
        return api_error(StatusCode::NOT_FOUND, "Selected peer is no longer available");
    };
    let Ok(ip) = peer.ip.parse::<IpAddr>() else {
        return api_error(StatusCode::BAD_REQUEST, "Peer IP address is invalid");
    };
    let peer_addr = SocketAddr::new(ip, peer.tcp_port);
    let peer_label = format!("{} ({})", peer.hostname, peer.ip);
    let folder_name = q
        .folder_name
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Dropped Files".to_string());
    let conflict_mode = q.conflict_mode.unwrap_or_default();

    let mut stream = match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(peer_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return api_error(
                StatusCode::BAD_GATEWAY,
                format!(
                    "Could not reach peer on port {} — click Fix Firewall on the receiving PC ({e})",
                    peer_addr.port()
                ),
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "Could not reach peer on port {} — click Fix Firewall on the receiving PC",
                    peer_addr.port()
                ),
            )
        }
    };
    let _awake = KeepAwakeGuard::acquire();
    configure_tcp_keepalive(&stream);

    let transfer_id = generate_id("drop");
    let transfer = Arc::new(ActiveTransferState::new(
        transfer_id.clone(),
        TransferDirection::Send,
        TransferPhase::WaitingAccept,
        peer_label,
        folder_name.clone(),
        q.total_bytes.unwrap_or(0),
        q.total_files.unwrap_or(0),
    ));
    ctx.state
        .register_active_transfer(Arc::clone(&transfer))
        .await;

    let header = TransferHeader {
        transfer_id: transfer_id.clone(),
        sender_hostname: ctx.state.hostname.clone(),
        folder_name,
        total_bytes: q.total_bytes.unwrap_or(0),
        total_files: q.total_files.unwrap_or(0),
        conflict_mode,
        resume_token: q.resume_token.clone(),
        has_manifest: false,
        manifest_compressed: false,
        payload_kind: PayloadKind::Folder,
        text_preview: None,
        pin: q.pin.clone(),
        use_zstd: false,
        verify_blake3: false,
        preflight_only: false,
    };

    if let Err(e) = write_json_frame(&mut stream, &header, crate::protocol::MAX_HEADER_BYTES).await {
        transfer.set_error(e.to_string()).await;
        ctx.state.finish_active_transfer(&transfer_id).await;
        return api_error(StatusCode::BAD_GATEWAY, format!("Handshake failed: {e}"));
    }

    let decision: TransferDecision =
        match tokio::time::timeout(
            Duration::from_secs(300),
            read_json_frame(&mut stream, crate::protocol::MAX_HEADER_BYTES),
        )
        .await
        {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => {
                transfer.set_error(e.to_string()).await;
                ctx.state.finish_active_transfer(&transfer_id).await;
                return api_error(StatusCode::BAD_GATEWAY, format!("Peer read error: {e}"));
            }
            Err(_) => {
                transfer
                    .set_error("Timed out waiting for peer acceptance".to_string())
                    .await;
                ctx.state.finish_active_transfer(&transfer_id).await;
                return api_error(StatusCode::GATEWAY_TIMEOUT, "Peer acceptance timed out");
            }
        };

    if !decision.accepted {
        transfer.set_phase(TransferPhase::Declined).await;
        ctx.state.finish_active_transfer(&transfer_id).await;
        let status = if decision.pin_required {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        return api_error(
            status,
            decision.reason.unwrap_or_else(|| "Declined by peer".to_string()),
        );
    }

    transfer.set_phase(TransferPhase::Active).await;

    let (entry_tx, mut entry_rx) = mpsc::channel::<DropTarEntry>(4);
    let (duplex_tx, mut duplex_rx) = tokio::io::duplex(DUPLEX_BUFFER_SIZE);

    let transfer_tar = Arc::clone(&transfer);
    let tar_handle = tokio::task::spawn_blocking(move || -> io::Result<()> {
        let sync_bridge = SyncIoBridge::new(duplex_tx);
        let buf_writer = BufWriter::with_capacity(IO_BUFFER_SIZE, sync_bridge);
        let mut builder = Builder::new(buf_writer);

        while let Some(item) = entry_rx.blocking_recv() {
            transfer_tar.try_set_current_file(&item.rel_path);
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_size(item.size);
            hdr.set_mode(0o644);
            let reader = ChannelChunkReader {
                rx: item.chunks,
                current: Bytes::new(),
                offset: 0,
                transfer: Arc::clone(&transfer_tar),
            };
            builder.append_data(&mut hdr, &item.rel_path, reader)?;
            transfer_tar.inc_files_completed();
        }
        builder.finish()?;
        builder.into_inner()?.flush()?;
        Ok(())
    });

    let transfer_net = Arc::clone(&transfer);
    let state_net = Arc::clone(&ctx.state);
    let net_handle = tokio::spawn(async move {
        write_chunked_tar_from_duplex_throttled(
            &mut duplex_rx,
            &mut stream,
            Some(&transfer_net),
            Some(&state_net),
        )
        .await?;
        let result: TransferResult = tokio::time::timeout(
            Duration::from_secs(60),
            read_json_frame(&mut stream, crate::protocol::MAX_HEADER_BYTES),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Confirmation timeout"))??;
        let _ = write_session_end(&mut stream).await;
        Ok::<TransferResult, io::Error>(result)
    });

    let mut pending_rel_path: Option<String> = None;
    let mut pending_size: Option<u64> = None;
    let mut upload_err: Option<String> = None;

    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                upload_err = Some(format!("Multipart error: {e}"));
                break;
            }
        };
        let fname = field.name().unwrap_or("").to_string();
        if fname == "path" {
            if let Ok(t) = field.text().await {
                pending_rel_path = Some(t);
            }
            continue;
        }
        if fname == "size" {
            if let Ok(t) = field.text().await {
                pending_size = t.trim().parse::<u64>().ok();
            }
            continue;
        }
        let raw_path = pending_rel_path
            .take()
            .or_else(|| field.file_name().map(|s| s.to_string()))
            .unwrap_or_default();
        let size = pending_size.take().unwrap_or(0);
        if raw_path.is_empty() {
            continue;
        }
        let rel_path = match sanitize_relative_path(&raw_path) {
            Ok(p) if !p.as_os_str().is_empty() => p.to_string_lossy().replace('\\', "/"),
            Ok(_) => continue,
            Err(e) => {
                upload_err = Some(e);
                break;
            }
        };

        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes, String>>(8);
        if entry_tx
            .send(DropTarEntry {
                rel_path,
                size,
                chunks: chunk_rx,
            })
            .await
            .is_err()
        {
            upload_err = Some("Transfer stream closed early".to_string());
            break;
        }

        let mut f = field;
        loop {
            match f.chunk().await {
                Ok(Some(bytes)) => {
                    if chunk_tx.send(Ok(bytes)).await.is_err() {
                        upload_err = Some("Tar stream aborted".to_string());
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let msg = format!("Chunk read failed: {e}");
                    let _ = chunk_tx.send(Err(msg.clone())).await;
                    upload_err = Some(msg);
                    break;
                }
            }
        }
        if upload_err.is_some() {
            break;
        }
    }

    drop(entry_tx);

    let tar_res = tar_handle.await;
    let net_res = net_handle.await;

    if let Some(err) = upload_err {
        transfer.set_error(err.clone()).await;
        ctx.state.finish_active_transfer(&transfer_id).await;
        return api_error(StatusCode::BAD_REQUEST, err);
    }

    match (tar_res, net_res) {
        (Ok(Ok(())), Ok(Ok(res))) if res.ok => {
            transfer.set_phase(TransferPhase::Completed).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            Json(res).into_response()
        }
        (Ok(Ok(())), Ok(Ok(res))) => {
            let msg = res.error.clone().unwrap_or_else(|| "Peer failed".to_string());
            transfer.set_error(msg.clone()).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            api_error(StatusCode::BAD_GATEWAY, msg)
        }
        (Ok(Err(e)), _) => {
            let msg = format!("Tar build error: {e}");
            transfer.set_error(msg.clone()).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            api_error(StatusCode::INTERNAL_SERVER_ERROR, msg)
        }
        (_, Ok(Err(e))) => {
            let msg = format!("Network transfer error: {e}");
            transfer.set_error(msg.clone()).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            api_error(StatusCode::BAD_GATEWAY, msg)
        }
        _ => {
            let msg = "Transfer task panicked".to_string();
            transfer.set_error(msg.clone()).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            api_error(StatusCode::INTERNAL_SERVER_ERROR, msg)
        }
    }
}

#[derive(Deserialize)]
struct CancelTransferRequest {
    transfer_id: Option<String>,
}

async fn post_cancel_transfer(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<CancelTransferRequest>,
) -> Json<serde_json::Value> {
    {
        let guard = ctx.state.active_transfers.read().await;
        if let Some(ref tid) = req.transfer_id {
            if let Some(t) = guard.get(tid) {
                t.cancel();
            }
        } else {
            for t in guard.values() {
                t.cancel();
            }
        }
    }
    ctx.state.notify_ui();
    Json(serde_json::json!({ "cancelled": true }))
}

#[derive(Deserialize)]
struct RespondTransferRequest {
    transfer_id: String,
    accept: bool,
    #[serde(default)]
    merge_into_receive_dir: bool,
}

async fn post_respond_transfer(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<RespondTransferRequest>,
) -> Response {
    let entry = {
        let mut pending = ctx.state.pending_incoming.lock().await;
        pending.remove(&req.transfer_id)
    };
    let Some(entry) = entry else {
        return api_error(
            StatusCode::NOT_FOUND,
            "Transfer request already expired or handled",
        );
    };
    let _ = entry.responder.send(IncomingDecision {
        accept: req.accept,
        merge_into_receive_dir: req.merge_into_receive_dir,
    });
    ctx.state.notify_ui();
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn post_shutdown(State(ctx): State<WebServerCtx>) -> Json<serde_json::Value> {
    crate::storage::save_config(&ctx.state).await;
    crate::storage::save_queue(&ctx.state).await;
    let _ = ctx.state.shutdown_tx.send(true);
    Json(serde_json::json!({ "shutting_down": true }))
}

// =============================================================================
// Mode A Endpoints (Browser Download .tar + Browser Drag-and-Drop Folder Upload)
// =============================================================================

#[derive(Serialize)]
struct ModeAShareInfo {
    id: String,
    name: String,
    total_files: u64,
    total_bytes: u64,
    scanning: bool,
}

async fn get_mode_a_shares(
    State(ctx): State<WebServerCtx>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_mode_a_auth(&ctx, &headers).await {
        return resp;
    }
    let shares = ctx.state.shared_folders.read().await;
    let out: Vec<ModeAShareInfo> = shares
        .iter()
        .map(|s| ModeAShareInfo {
            id: s.id.clone(),
            name: s.name.clone(),
            total_files: s.total_files,
            total_bytes: s.total_bytes,
            scanning: s.scanning,
        })
        .collect();
    Json(out).into_response()
}

#[derive(Deserialize)]
struct ModeABrowseQuery {
    id: String,
    sub: Option<String>,
}

#[derive(Serialize)]
struct ModeABrowseEntry {
    name: String,
    sub_path: String,
    is_dir: bool,
    size: u64,
}

#[derive(Serialize)]
struct ModeABrowseResponse {
    share_id: String,
    share_name: String,
    current_sub: String,
    entries: Vec<ModeABrowseEntry>,
}

async fn get_mode_a_browse(
    State(ctx): State<WebServerCtx>,
    headers: HeaderMap,
    Query(q): Query<ModeABrowseQuery>,
) -> Response {
    if let Err(resp) = require_mode_a_auth(&ctx, &headers).await {
        return resp;
    }
    let share = {
        let shares = ctx.state.shared_folders.read().await;
        shares.iter().find(|s| s.id == q.id).cloned()
    };
    let Some(share) = share else {
        return api_error(StatusCode::NOT_FOUND, "Shared folder not found");
    };

    let clean_sub = match q.sub.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match sanitize_relative_path(raw) {
            Ok(p) => p,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
        },
        None => PathBuf::new(),
    };

    let target_dir = if clean_sub.as_os_str().is_empty() {
        PathBuf::from(&share.path)
    } else {
        PathBuf::from(&share.path).join(&clean_sub)
    };

    let share_id = share.id.clone();
    let share_name = share.name.clone();
    let sub_display = clean_sub.to_string_lossy().replace('\\', "/");

    let res = tokio::task::spawn_blocking(move || {
        let long = to_windows_long_path(&target_dir);
        let md = std::fs::symlink_metadata(&long)
            .map_err(|e| format!("Cannot read shared folder: {e}"))?;
        if !md.is_dir() {
            return Err("Path is not a directory".to_string());
        }
        let mut items = Vec::new();
        for entry in std::fs::read_dir(&long)
            .map_err(|e| format!("Cannot list directory: {e}"))?
            .flatten()
        {
            let ep = entry.path();
            let emd = match std::fs::symlink_metadata(to_windows_long_path(&ep)) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if emd.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let sub_path = if sub_display.is_empty() {
                name.clone()
            } else {
                format!("{sub_display}/{name}")
            };
            items.push(ModeABrowseEntry {
                name,
                sub_path,
                is_dir: emd.is_dir(),
                size: if emd.is_file() { emd.len() } else { 0 },
            });
        }
        items.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(ModeABrowseResponse {
            share_id,
            share_name,
            current_sub: sub_display,
            entries: items,
        })
    })
    .await;

    match res {
        Ok(Ok(data)) => Json(data).into_response(),
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ModeADownloadQuery {
    id: String,
    sub: Option<String>,
}

async fn get_mode_a_download(
    State(ctx): State<WebServerCtx>,
    headers: HeaderMap,
    Query(q): Query<ModeADownloadQuery>,
) -> Response {
    if let Err(resp) = require_mode_a_auth(&ctx, &headers).await {
        return resp;
    }
    let share = {
        let shares = ctx.state.shared_folders.read().await;
        shares.iter().find(|s| s.id == q.id).cloned()
    };
    let Some(share) = share else {
        return api_error(StatusCode::NOT_FOUND, "Shared folder not found");
    };

    let clean_sub = match q.sub.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match sanitize_relative_path(raw) {
            Ok(p) => p,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
        },
        None => PathBuf::new(),
    };

    let source_path = if clean_sub.as_os_str().is_empty() {
        PathBuf::from(&share.path)
    } else {
        PathBuf::from(&share.path).join(&clean_sub)
    };

    let long_src = to_windows_long_path(&source_path);
    if !long_src.exists() {
        return api_error(StatusCode::NOT_FOUND, "Target folder or file no longer exists");
    }

    let archive_name = if clean_sub.as_os_str().is_empty() {
        share.name.clone()
    } else {
        clean_sub
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| share.name.clone())
    };

    let (total_bytes, total_files) = if clean_sub.as_os_str().is_empty() && !share.scanning {
        (share.total_bytes, share.total_files)
    } else {
        let p_scan = source_path.clone();
        match tokio::task::spawn_blocking(move || scan_folder_sync(&p_scan)).await {
            Ok(Ok(stats)) => (stats.total_bytes, stats.total_files),
            _ => (0, 0),
        }
    };

    let transfer_id = generate_id("dl");
    let transfer = Arc::new(ActiveTransferState::new(
        transfer_id.clone(),
        TransferDirection::ModeADownload,
        TransferPhase::Active,
        "Browser Client".to_string(),
        archive_name.clone(),
        total_bytes,
        total_files,
    ));
    ctx.state
        .register_active_transfer(Arc::clone(&transfer))
        .await;

    let (duplex_tx, duplex_rx) = tokio::io::duplex(DUPLEX_BUFFER_SIZE);
    let tar_name = archive_name.clone();
    let transfer_clone = Arc::clone(&transfer);

    let tar_handle = tokio::task::spawn_blocking(move || {
        let sync_bridge = SyncIoBridge::new(duplex_tx);
        let buf_writer = BufWriter::with_capacity(IO_BUFFER_SIZE, sync_bridge);
        write_folder_tar_sync(&source_path, &tar_name, buf_writer, Some(&transfer_clone))
    });

    let state_finish = Arc::clone(&ctx.state);
    let tid_finish = transfer_id.clone();
    let transfer_finish = Arc::clone(&transfer);
    tokio::spawn(async move {
        let _awake = KeepAwakeGuard::acquire();
        match tar_handle.await {
            Ok(Ok(())) => {
                transfer_finish.set_phase(TransferPhase::Completed).await;
            }
            Ok(Err(e)) => {
                transfer_finish
                    .set_error(format!("Stream ended/aborted: {e}"))
                    .await;
            }
            Err(e) => {
                transfer_finish
                    .set_error(format!("Tar stream task failed: {e}"))
                    .await;
            }
        }
        state_finish.finish_active_transfer(&tid_finish).await;
    });

    let stream = ReaderStream::with_capacity(duplex_rx, 256 * 1024);
    let body = Body::from_stream(stream);

    let tar_filename = format!("{archive_name}.tar");
    let ascii_safe: String = tar_filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let utf8_encoded = utf8_percent_encode(&tar_filename, RFC5987_ENCODE_SET).to_string();
    let content_disp = format!(
        "attachment; filename=\"{ascii_safe}\"; filename*=UTF-8''{utf8_encoded}"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-tar"),
    );
    if let Ok(val) = HeaderValue::from_str(&content_disp) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    (StatusCode::OK, headers, body).into_response()
}

#[derive(Deserialize)]
struct ModeAUploadQuery {
    transfer_id: Option<String>,
    folder_name: Option<String>,
    total_bytes: Option<u64>,
    total_files: Option<u64>,
    conflict_mode: Option<ConflictMode>,
    batch_done: Option<bool>,
}

#[derive(Serialize)]
struct ModeAUploadResponse {
    transfer_id: String,
    files_written: u64,
    files_skipped: u64,
    bytes_written: u64,
}

async fn post_mode_a_upload(
    State(ctx): State<WebServerCtx>,
    headers: HeaderMap,
    Query(q): Query<ModeAUploadQuery>,
    mut multipart: Multipart,
) -> Response {
    if let Err(resp) = require_mode_a_auth(&ctx, &headers).await {
        return resp;
    }
    let _awake = KeepAwakeGuard::acquire();
    let dest_root = ctx.state.receive_dir.read().await.clone();
    if let Err(e) = tokio::fs::create_dir_all(to_windows_long_path(&dest_root)).await {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Cannot create destination directory: {e}"),
        );
    }

    let conflict_mode = q.conflict_mode.unwrap_or_default();
    let standalone = q.transfer_id.is_none();
    let transfer_id = q
        .transfer_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| generate_id("ul"));

    let transfer = {
        let existing = {
            let guard = ctx.state.active_transfers.read().await;
            guard.get(&transfer_id).cloned()
        };
        if let Some(t) = existing {
            t
        } else {
            let t = Arc::new(ActiveTransferState::new(
                transfer_id.clone(),
                TransferDirection::ModeAUpload,
                TransferPhase::Active,
                "Browser Client".to_string(),
                q.folder_name
                    .clone()
                    .unwrap_or_else(|| "Browser Upload".to_string()),
                q.total_bytes.unwrap_or(0),
                q.total_files.unwrap_or(0),
            ));
            ctx.state.register_active_transfer(Arc::clone(&t)).await;
            t
        }
    };

    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    created_dirs.insert(dest_root.clone());

    let mut pending_rel_path: Option<String> = None;
    let mut pending_size: Option<u64> = None;
    let mut files_written = 0u64;
    let mut files_skipped = 0u64;
    let mut bytes_written = 0u64;

    loop {
        if transfer.is_cancelled() {
            let msg = "Transfer cancelled".to_string();
            transfer.set_error(msg.clone()).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            return api_error(StatusCode::CONFLICT, msg);
        }

        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                let msg = format!("Multipart stream error: {e}");
                transfer.set_error(msg.clone()).await;
                ctx.state.finish_active_transfer(&transfer_id).await;
                return api_error(StatusCode::BAD_REQUEST, msg);
            }
        };

        let field_name = field.name().unwrap_or("").to_string();
        if field_name == "path" {
            match field.text().await {
                Ok(txt) => pending_rel_path = Some(txt),
                Err(e) => {
                    let msg = format!("Invalid path field: {e}");
                    transfer.set_error(msg.clone()).await;
                    ctx.state.finish_active_transfer(&transfer_id).await;
                    return api_error(StatusCode::BAD_REQUEST, msg);
                }
            }
            continue;
        }
        if field_name == "path_encoded" {
            match field.text().await {
                Ok(txt) => {
                    pending_rel_path =
                        Some(percent_decode_str(&txt).decode_utf8_lossy().into_owned());
                }
                Err(e) => {
                    let msg = format!("Invalid encoded path field: {e}");
                    transfer.set_error(msg.clone()).await;
                    ctx.state.finish_active_transfer(&transfer_id).await;
                    return api_error(StatusCode::BAD_REQUEST, msg);
                }
            }
            continue;
        }
        if field_name == "size" {
            if let Ok(txt) = field.text().await {
                pending_size = txt.trim().parse::<u64>().ok();
            }
            continue;
        }

        let raw_path = pending_rel_path
            .take()
            .or_else(|| field.file_name().map(|s| s.to_string()))
            .unwrap_or_default();
        let expected_size = pending_size.take();

        if raw_path.is_empty() {
            continue;
        }

        let rel_path = match sanitize_relative_path(&raw_path) {
            Ok(p) if !p.as_os_str().is_empty() => p,
            Ok(_) => continue,
            Err(e) => {
                transfer.set_error(e.clone()).await;
                ctx.state.finish_active_transfer(&transfer_id).await;
                return api_error(StatusCode::BAD_REQUEST, e);
            }
        };

        let target_path = dest_root.join(&rel_path);
        if let Some(parent) = target_path.parent() {
            if !created_dirs.contains(parent) {
                let long_parent = to_windows_long_path(parent);
                if let Err(e) = tokio::fs::create_dir_all(&long_parent).await {
                    let msg = format!("Failed creating directory: {e}");
                    transfer.set_error(msg.clone()).await;
                    ctx.state.finish_active_transfer(&transfer_id).await;
                    return api_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
                }
                created_dirs.insert(parent.to_path_buf());
            }
        }

        let rel_display = rel_path.to_string_lossy().replace('\\', "/");
        transfer.try_set_current_file(&rel_display);

        let long_target = to_windows_long_path(&target_path);

        if matches!(conflict_mode, ConflictMode::SkipIdentical) {
            if let Some(sz) = expected_size {
                if let Ok(existing) = tokio::fs::metadata(&long_target).await {
                    if existing.is_file() && existing.len() == sz {
                        let mut f = field;
                        while let Ok(Some(_)) = f.chunk().await {}
                        files_skipped += 1;
                        transfer.add_bytes(sz);
                        transfer.inc_files_skipped();
                        transfer.inc_files_completed();
                        continue;
                    }
                }
            }
        }

        let part_path = part_path_for(&target_path);
        let long_part = to_windows_long_path(&part_path);

        let file = match tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&long_part)
            .await
        {
            Ok(f) => f,
            Err(e) => {
                let msg = format!("Failed creating '{}': {e}", rel_display);
                transfer.set_error(msg.clone()).await;
                ctx.state.finish_active_transfer(&transfer_id).await;
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
            }
        };

        let mut writer = AsyncBufWriter::with_capacity(256 * 1024, file);
        let mut f = field;
        loop {
            match f.chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(e) = writer.write_all(&chunk).await {
                        drop(writer);
                        let _ = tokio::fs::remove_file(&long_part).await;
                        let msg = format!("Disk write error for '{}': {e}", rel_display);
                        transfer.set_error(msg.clone()).await;
                        ctx.state.finish_active_transfer(&transfer_id).await;
                        return api_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
                    }
                    let n = chunk.len() as u64;
                    bytes_written += n;
                    transfer.add_bytes(n);
                }
                Ok(None) => break,
                Err(e) => {
                    drop(writer);
                    let _ = tokio::fs::remove_file(&long_part).await;
                    let msg = format!("Upload chunk error for '{}': {e}", rel_display);
                    transfer.set_error(msg.clone()).await;
                    ctx.state.finish_active_transfer(&transfer_id).await;
                    return api_error(StatusCode::BAD_REQUEST, msg);
                }
            }
        }

        if let Err(e) = writer.flush().await {
            drop(writer);
            let _ = tokio::fs::remove_file(&long_part).await;
            let msg = format!("Flush error for '{}': {e}", rel_display);
            transfer.set_error(msg.clone()).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
        drop(writer);

        if let Err(e) = promote_part_file_async(&long_part, &long_target).await {
            let _ = tokio::fs::remove_file(&long_part).await;
            let msg = format!("Failed finalizing '{}': {e}", rel_display);
            transfer.set_error(msg.clone()).await;
            ctx.state.finish_active_transfer(&transfer_id).await;
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }

        files_written += 1;
        transfer.inc_files_completed();
    }

    if standalone || q.batch_done.unwrap_or(false) {
        if standalone {
            transfer.total_bytes.store(bytes_written, Ordering::Relaxed);
            transfer
                .total_files
                .store(files_written + files_skipped, Ordering::Relaxed);
        }
        transfer.set_phase(TransferPhase::Completed).await;
        ctx.state.finish_active_transfer(&transfer_id).await;
    }

    Json(ModeAUploadResponse {
        transfer_id,
        files_written,
        files_skipped,
        bytes_written,
    })
    .into_response()
}

pub fn format_path_for_display(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

// =============================================================================
// v0.3 Power-User Endpoints: PIN Auth, QR SVG, Text Drop, Favorites, Retry,
// Pause/Resume, Pre-Flight, Cleanup, Shell Context Menu & Diagnostics
// =============================================================================

#[derive(Deserialize)]
struct ModeAAuthRequest {
    pin: String,
}

async fn post_mode_a_auth(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<ModeAAuthRequest>,
) -> Response {
    let expected = ctx.state.pin_hash.read().await.clone();
    if let Some(expected_hash) = expected {
        if crate::storage::hash_pin(req.pin.trim()) != expected_hash {
            return api_error(StatusCode::UNAUTHORIZED, "Invalid PIN");
        }
    }
    let tok = generate_id("sess");
    {
        let mut sessions = ctx.state.mode_a_sessions.write().await;
        sessions.insert(tok.clone());
    }
    let cookie = format!("wd_session={tok}; HttpOnly; SameSite=Strict; Path=/");
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, val);
    }
    (StatusCode::OK, headers, Json(serde_json::json!({ "ok": true }))).into_response()
}

#[derive(Deserialize)]
struct QrQuery {
    url: Option<String>,
}

async fn get_mode_a_qr_svg(
    State(ctx): State<WebServerCtx>,
    Query(q): Query<QrQuery>,
) -> Response {
    let url = match q.url.filter(|s| !s.trim().is_empty()) {
        Some(u) => u,
        None => ctx
            .state
            .network_status
            .read()
            .await
            .mode_a_url
            .clone()
            .unwrap_or_else(|| format!("http://127.0.0.1:{}", ctx.state.mode_a_port)),
    };

    let Ok(code) = qrcode::QrCode::new(url.as_bytes()) else {
        return api_error(StatusCode::BAD_REQUEST, "Could not encode QR URL");
    };
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
        svg,
    )
        .into_response()
}

#[derive(Deserialize)]
struct ModeATextRequest {
    content: String,
    sender_hostname: Option<String>,
}

async fn post_mode_a_text(
    State(ctx): State<WebServerCtx>,
    headers: HeaderMap,
    Json(req): Json<ModeATextRequest>,
) -> Response {
    if let Err(resp) = require_mode_a_auth(&ctx, &headers).await {
        return resp;
    }
    if req.content.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "Text cannot be empty");
    }
    if req.content.len() > crate::protocol::MAX_TEXT_BYTES {
        return api_error(StatusCode::PAYLOAD_TOO_LARGE, "Text exceeds 2 MB limit");
    }
    let lower = req.content.trim().to_lowercase();
    let is_url = lower.starts_with("http://") || lower.starts_with("https://");
    {
        let mut clips = ctx.state.recent_clips.write().await;
        clips.insert(
            0,
            ReceivedClip {
                id: generate_id("clip"),
                sender_hostname: req
                    .sender_hostname
                    .unwrap_or_else(|| "Browser Client".to_string()),
                sender_ip: "Browser".to_string(),
                content: req.content,
                is_url,
                received_at_unix_ms: now_unix_ms(),
            },
        );
        clips.truncate(30);
    }
    ctx.state.notify_ui();
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct SendTextRequest {
    peer_id: String,
    text: String,
    pin: Option<String>,
}

async fn post_send_text(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<SendTextRequest>,
) -> Response {
    let peer = {
        let peers = ctx.state.peers.read().await;
        peers.get(&req.peer_id).cloned()
    };
    let Some(peer) = peer else {
        return api_error(StatusCode::NOT_FOUND, "Selected peer is no longer available");
    };
    let Ok(ip) = peer.ip.parse::<IpAddr>() else {
        return api_error(StatusCode::BAD_REQUEST, "Peer IP address is invalid");
    };
    let peer_addr = SocketAddr::new(ip, peer.tcp_port);
    match send_text_to_peer(
        Some(&ctx.state),
        peer_addr,
        ctx.state.hostname.clone(),
        req.text,
        req.pin,
    )
    .await
    {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) if e.starts_with("PIN_REQUIRED") => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": e, "pin_required": true })),
        )
            .into_response(),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e),
    }
}

async fn delete_clip(
    State(ctx): State<WebServerCtx>,
    AxumPath(id): AxumPath<String>,
) -> Json<serde_json::Value> {
    let mut clips = ctx.state.recent_clips.write().await;
    clips.retain(|c| c.id != id);
    drop(clips);
    ctx.state.notify_ui();
    Json(serde_json::json!({ "ok": true }))
}

async fn post_clear_clips(State(ctx): State<WebServerCtx>) -> Json<serde_json::Value> {
    ctx.state.recent_clips.write().await.clear();
    ctx.state.notify_ui();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct StagePathsRequest {
    paths: Vec<String>,
}

async fn post_stage_paths(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<StagePathsRequest>,
) -> Json<serde_json::Value> {
    {
        let mut staged = ctx.state.staged_paths.write().await;
        for raw in req.paths {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !staged.iter().any(|p| p.eq_ignore_ascii_case(trimmed)) {
                staged.push(trimmed.to_string());
            }
        }
    }
    ctx.state.notify_ui();
    Json(serde_json::json!({ "ok": true }))
}

async fn post_clear_staged(State(ctx): State<WebServerCtx>) -> Json<serde_json::Value> {
    ctx.state.staged_paths.write().await.clear();
    ctx.state.notify_ui();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct ShellMenuRequest {
    enable: bool,
}

#[cfg(windows)]
fn is_shell_context_menu_installed_sync() -> bool {
    std::process::Command::new("reg")
        .args(["query", r"HKCU\Software\Classes\Directory\shell\WireDrop"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_shell_context_menu_installed_sync() -> bool {
    false
}

#[cfg(windows)]
fn set_shell_context_menu_sync(enable: bool) -> Result<(), String> {
    if enable {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let exe_str = exe.to_string_lossy();
        let cmd_val = format!("\"{exe_str}\" --send \"%1\"");

        for base in [
            r"HKCU\Software\Classes\Directory\shell\WireDrop",
            r"HKCU\Software\Classes\*\shell\WireDrop",
        ] {
            let st1 = std::process::Command::new("reg")
                .args(["add", base, "/ve", "/d", "Send with WireDrop", "/f"])
                .status()
                .map_err(|e| format!("reg add failed: {e}"))?;
            if !st1.success() {
                return Err("Failed adding Explorer context menu entry".to_string());
            }
            let _ = std::process::Command::new("reg")
                .args(["add", base, "/v", "Icon", "/d", &format!("{exe_str},0"), "/f"])
                .status();
            let cmd_key = format!(r"{base}\command");
            let st2 = std::process::Command::new("reg")
                .args(["add", &cmd_key, "/ve", "/d", &cmd_val, "/f"])
                .status()
                .map_err(|e| format!("reg add command failed: {e}"))?;
            if !st2.success() {
                return Err("Failed adding Explorer context menu command".to_string());
            }
        }
    } else {
        for base in [
            r"HKCU\Software\Classes\Directory\shell\WireDrop",
            r"HKCU\Software\Classes\*\shell\WireDrop",
        ] {
            let _ = std::process::Command::new("reg")
                .args(["delete", base, "/f"])
                .status();
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_shell_context_menu_sync(_enable: bool) -> Result<(), String> {
    Err("Windows Explorer context menu is only supported on Windows".to_string())
}

async fn get_shell_context_menu() -> Json<serde_json::Value> {
    let installed = tokio::task::spawn_blocking(is_shell_context_menu_installed_sync)
        .await
        .unwrap_or(false);
    Json(serde_json::json!({ "installed": installed }))
}

async fn post_shell_context_menu(Json(req): Json<ShellMenuRequest>) -> Response {
    let enable = req.enable;
    match tokio::task::spawn_blocking(move || set_shell_context_menu_sync(enable)).await {
        Ok(Ok(())) => Json(serde_json::json!({ "installed": enable })).into_response(),
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_cleanup_parts(State(ctx): State<WebServerCtx>) -> Response {
    let receive_active = {
        let active = ctx.state.active_transfers.read().await;
        active.values().any(|t| {
            matches!(
                t.direction,
                TransferDirection::Receive | TransferDirection::ModeAUpload
            )
        })
    };
    if receive_active {
        return api_error(
            StatusCode::CONFLICT,
            "Cannot clean partial files while a receive or upload transfer is active",
        );
    }

    let receive_dir = ctx.state.receive_dir.read().await.clone();
    let (deleted_files, reclaimed_bytes) = tokio::task::spawn_blocking(move || {
        crate::storage::cleanup_stale_part_files_sync(&receive_dir, None)
    })
    .await
    .unwrap_or((0, 0));

    ctx.state
        .log_diag(format!(
            "Cleaned {deleted_files} partial file(s), reclaimed {reclaimed_bytes} bytes"
        ))
        .await;
    Json(serde_json::json!({
        "deleted_files": deleted_files,
        "reclaimed_bytes": reclaimed_bytes
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ToggleFavoriteRequest {
    hostname: String,
    label: Option<String>,
}

async fn post_toggle_favorite(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<ToggleFavoriteRequest>,
) -> Json<serde_json::Value> {
    let target_host = req.hostname.trim();
    let is_fav = {
        let mut favs = ctx.state.favorites.write().await;
        if let Some(pos) = favs
            .iter()
            .position(|f| f.hostname.eq_ignore_ascii_case(target_host))
        {
            favs.remove(pos);
            false
        } else {
            favs.push(FavoritePeer {
                hostname: target_host.to_string(),
                label: req.label,
            });
            true
        }
    };
    crate::storage::save_config(&ctx.state).await;
    ctx.state.notify_ui();
    Json(serde_json::json!({ "is_favorite": is_fav }))
}

#[derive(Deserialize)]
struct PreflightRequest {
    peer_id: String,
    folder_name: String,
    manifest: Vec<ManifestFile>,
    total_bytes: u64,
    conflict_mode: Option<ConflictMode>,
    pin: Option<String>,
}

async fn post_transfer_preflight(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<PreflightRequest>,
) -> Response {
    let peer = {
        let peers = ctx.state.peers.read().await;
        peers.get(&req.peer_id).cloned()
    };
    let Some(peer) = peer else {
        return api_error(StatusCode::NOT_FOUND, "Selected peer is no longer available");
    };
    let Ok(ip) = peer.ip.parse::<IpAddr>() else {
        return api_error(StatusCode::BAD_REQUEST, "Peer IP address is invalid");
    };
    let peer_addr = SocketAddr::new(ip, peer.tcp_port);
    let cm = req.conflict_mode.unwrap_or(ConflictMode::SkipIdentical);
    match preflight_folder_with_peer(
        &ctx.state,
        peer_addr,
        &req.folder_name,
        req.manifest,
        req.total_bytes,
        cm,
        req.pin,
    )
    .await
    {
        Ok((resume_token, resp)) => {
            Json(serde_json::json!({ "resume_token": resume_token, "resp": resp })).into_response()
        }
        Err(e) if e.starts_with("PIN_REQUIRED") => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": e, "pin_required": true })),
        )
            .into_response(),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e),
    }
}

#[derive(Deserialize)]
struct RetryTransferRequest {
    transfer_id: String,
    pin: Option<String>,
}

async fn post_transfer_retry(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<RetryTransferRequest>,
) -> Response {
    let entry = {
        let recent = ctx.state.recent_transfers.read().await;
        recent
            .iter()
            .find(|r| r.transfer_id == req.transfer_id)
            .cloned()
    };
    let Some(entry) = entry else {
        return api_error(StatusCode::NOT_FOUND, "Transfer entry not found in history");
    };
    let (Some(folder_path), Some(peer_ip), Some(peer_port)) =
        (entry.folder_path, entry.peer_ip, entry.peer_port)
    else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Transfer history item cannot be retried automatically",
        );
    };
    if !to_windows_long_path(Path::new(&folder_path)).exists() {
        return api_error(StatusCode::BAD_REQUEST, "Source folder no longer exists");
    }

    let q_item = QueuedFolderItem {
        id: generate_id("q"),
        peer_id: format!("retry:{peer_ip}"),
        peer_label: entry.peer_label,
        peer_ip,
        peer_port,
        folder_path,
        folder_name: entry.folder_name,
        total_files: entry.total_files,
        total_bytes: entry.total_bytes,
        conflict_mode: ConflictMode::SkipIdentical,
        resume_token: generate_id("res"),
        pin: req.pin,
        use_zstd: entry.use_zstd,
        verify_blake3: entry.verify_blake3,
        added_at_unix_ms: now_unix_ms(),
    };
    {
        let mut q = ctx.state.send_queue.lock().await;
        q.push(q_item);
    }
    ctx.state.queue_paused.store(false, Ordering::Release);
    crate::storage::save_queue(&ctx.state).await;
    ctx.state.queue_notify.notify_one();
    ctx.state.notify_ui();
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn post_transfer_pause(State(ctx): State<WebServerCtx>) -> Json<serde_json::Value> {
    ctx.state.queue_paused.store(true, Ordering::Release);
    {
        let active = ctx.state.active_transfers.read().await;
        for t in active.values() {
            if matches!(t.direction, TransferDirection::Send) {
                t.pause_cancel();
            }
        }
    }
    crate::storage::save_queue(&ctx.state).await;
    ctx.state.notify_ui();
    Json(serde_json::json!({ "paused": true }))
}

async fn post_transfer_resume(State(ctx): State<WebServerCtx>) -> Json<serde_json::Value> {
    ctx.state.queue_paused.store(false, Ordering::Release);
    ctx.state.queue_notify.notify_one();
    ctx.state.notify_ui();
    Json(serde_json::json!({ "paused": false }))
}

async fn get_diagnostics(State(ctx): State<WebServerCtx>) -> Json<serde_json::Value> {
    let snap = ctx.state.telemetry_snapshot().await;
    let logs: Vec<String> = ctx
        .state
        .diagnostics_log
        .lock()
        .await
        .iter()
        .cloned()
        .collect();
    let skipped_locked: Vec<String> = ctx
        .state
        .skipped_locked_log
        .lock()
        .await
        .iter()
        .cloned()
        .collect();

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "hostname": ctx.state.hostname,
        "ports": {
            "local_ui": ctx.state.local_ui_port.load(Ordering::Relaxed),
            "mode_a_http": ctx.state.mode_a_port,
            "mode_b_tcp": ctx.state.mode_b_port,
            "discovery_udp": ctx.state.discovery_port
        },
        "network": snap.network,
        "config_summary": {
            "receive_dir": snap.receive_dir,
            "auto_accept_mode": snap.auto_accept_mode,
            "default_conflict_mode": snap.default_conflict_mode,
            "pin_enabled": snap.pin_enabled,
            "bandwidth_limit_mbps": snap.bandwidth_limit_mbps,
            "enable_zstd": snap.enable_zstd,
            "verify_blake3": snap.verify_blake3,
            "ignore_os_junk": snap.ignore_os_junk,
            "skip_locked_files": snap.skip_locked_files,
            "sound_enabled": snap.sound_enabled,
            "queue_paused": snap.queue_paused
        },
        "skipped_locked_log": skipped_locked,
        "diagnostics_log": logs
    }))
}

#[derive(Deserialize)]
struct ProbePeerRequest {
    ip: String,
    port: Option<u16>,
}

async fn post_probe_peer(
    State(ctx): State<WebServerCtx>,
    Json(req): Json<ProbePeerRequest>,
) -> Response {
    let local_ip = ctx.state.network_status.read().await.selected_ip.clone();
    let parsed_ip = match resolve_peer_address_input(&req.ip, local_ip.as_deref()) {
        Ok(ip) => ip,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    let port = req.port.unwrap_or(ctx.state.mode_b_port);
    let res = probe_peer_reachability(IpAddr::V4(parsed_ip), port).await;
    Json(res).into_response()
}

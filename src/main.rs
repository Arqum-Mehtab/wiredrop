use serde::{Deserialize, Serialize};
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wiredrop::network::{
    is_apipa_ipv4, maybe_run_startup_autofix, refresh_network_status, resolve_peer_address_input,
    run_discovery_service,
};
use wiredrop::power::check_lid_close_sleeps_on_ac;
use wiredrop::protocol::{default_receive_dir, detect_hostname, AppState, SharedFolder};
use wiredrop::transfer::{
    run_mode_b_receiver, run_queue_worker, scan_folder_sync, send_text_to_peer,
    to_windows_long_path,
};
use wiredrop::web::{build_local_router, run_mode_a_server};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct CliOptions {
    no_browser: bool,
    auto_accept: Option<bool>,
    bind_all: Option<bool>,
    receive_dir: Option<PathBuf>,
    shares: Vec<PathBuf>,
    send_paths: Vec<String>,
    text_mode: bool,
    text_message: Option<String>,
    to_target: Option<String>,
    pin: Option<String>,
}

fn parse_cli_args() -> Result<CliOptions, String> {
    let mut opts = CliOptions {
        no_browser: false,
        auto_accept: None,
        bind_all: None,
        receive_dir: None,
        shares: Vec::new(),
        send_paths: Vec::new(),
        text_mode: false,
        text_message: None,
        to_target: None,
        pin: None,
    };

    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "WireDrop v{} - Portable Direct-Ethernet Folder Transfer Utility\n\
                     \n\
                     USAGE:\n\
                       wiredrop.exe [OPTIONS]\n\
                     \n\
                     OPTIONS:\n\
                       --no-browser          Do not automatically open the UI window\n\
                       --dir <PATH>          Set default receive destination folder\n\
                       --share <PATH>        Pre-share a folder for Mode A browser downloads (repeatable)\n\
                       --send <PATH>         Stage a file or folder in the Send panel (repeatable)\n\
                       --text [MSG]          Send an instant text/URL message without launching UI (reads stdin if omitted or '-')\n\
                       --to <TARGET>         Target IPv4, #short-code (e.g. #55.7), or hostname for --text\n\
                       --pin <PIN>           Transfer PIN when sending via --text\n\
                       --auto-accept         Automatically accept incoming Mode B transfers\n\
                       --bind-all            Bind Mode A HTTP server to 0.0.0.0:9090\n\
                       -h, --help            Print help information",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            "--no-browser" | "--headless" => opts.no_browser = true,
            "--auto-accept" => opts.auto_accept = Some(true),
            "--bind-all" => opts.bind_all = Some(true),
            "--dir" | "--receive-dir" => {
                let val = args
                    .next()
                    .ok_or_else(|| format!("Missing path after {arg}"))?;
                opts.receive_dir = Some(PathBuf::from(val));
            }
            "--share" => {
                let val = args
                    .next()
                    .ok_or_else(|| "Missing path after --share".to_string())?;
                opts.shares.push(PathBuf::from(val));
            }
            "--send" => {
                let val = args
                    .next()
                    .ok_or_else(|| "Missing path after --send".to_string())?;
                opts.send_paths.push(val);
            }
            "--text" => {
                opts.text_mode = true;
                if let Some(next_val) = args.peek() {
                    if !next_val.starts_with("--") && next_val != "-h" {
                        let msg = args.next().unwrap();
                        if msg != "-" {
                            opts.text_message = Some(msg);
                        }
                    }
                }
            }
            "--to" => {
                let val = args
                    .next()
                    .ok_or_else(|| "Missing target after --to".to_string())?;
                opts.to_target = Some(val);
            }
            "--pin" => {
                let val = args
                    .next()
                    .ok_or_else(|| "Missing PIN after --pin".to_string())?;
                opts.pin = Some(val);
            }
            other => {
                return Err(format!("Unknown argument: {other} (try --help)"));
            }
        }
    }

    Ok(opts)
}

#[cfg(windows)]
fn launch_app_window(url: &str) {
    use std::os::windows::process::CommandExt;

    let app_arg = format!("--app={url}");
    let edge_candidates = [
        "msedge.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ];
    for bin in edge_candidates {
        if bin == "msedge.exe" || std::path::Path::new(bin).exists() {
            if std::process::Command::new(bin)
                .arg(&app_arg)
                .spawn()
                .is_ok()
            {
                return;
            }
        }
    }

    let mut chrome_candidates: Vec<String> = vec![
        "chrome.exe".to_string(),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe".to_string(),
    ];
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        chrome_candidates.push(format!(r"{local_app}\Google\Chrome\Application\chrome.exe"));
    }
    for bin in chrome_candidates {
        if bin == "chrome.exe" || std::path::Path::new(&bin).exists() {
            if std::process::Command::new(&bin)
                .arg(&app_arg)
                .spawn()
                .is_ok()
            {
                return;
            }
        }
    }

    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(not(windows))]
fn launch_app_window(url: &str) {
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

#[derive(Serialize, Deserialize)]
struct InstanceLock {
    pid: u32,
    port: u16,
    #[serde(default)]
    exe_path: String,
    #[serde(default)]
    exe_modified_unix_secs: u64,
}

fn instance_lock_path() -> PathBuf {
    std::env::temp_dir().join("wiredrop-instance.json")
}

fn current_exe_fingerprint() -> (String, u64) {
    let Ok(exe) = std::env::current_exe() else {
        return (String::new(), 0);
    };
    let path_str = exe.to_string_lossy().into_owned();
    let mtime = std::fs::metadata(&exe)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (path_str, mtime)
}

async fn probe_existing_instance(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let fut = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
        stream
            .write_all(b"GET /api/info HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .ok()?;
        let mut buf = Vec::with_capacity(512);
        stream.read_to_end(&mut buf).await.ok()?;
        let txt = String::from_utf8_lossy(&buf);
        Some(txt.contains("200 OK") && txt.contains("instance_id"))
    };
    tokio::time::timeout(Duration::from_millis(400), fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn request_existing_shutdown(port: u16) {
    if port == 0 {
        return;
    }
    let fut = async {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
            let _ = stream
                .write_all(
                    b"POST /api/shutdown HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            let _ = stream.flush().await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(400), fut).await;
}

fn write_instance_lock(port: u16) {
    let (exe_path, exe_modified_unix_secs) = current_exe_fingerprint();
    let lock = InstanceLock {
        pid: std::process::id(),
        port,
        exe_path,
        exe_modified_unix_secs,
    };
    if let Ok(json) = serde_json::to_string(&lock) {
        let _ = std::fs::write(instance_lock_path(), json);
    }
}

fn cleanup_instance_lock() {
    let path = instance_lock_path();
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(lock) = serde_json::from_str::<InstanceLock>(&raw) {
            if lock.pid == std::process::id() {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

async fn raw_http_post_json(port: u16, path: &str, json_body: &[u8]) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(addr)).await
    else {
        return false;
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json_body.len()
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    if stream.write_all(json_body).await.is_err() {
        return false;
    }
    let _ = stream.flush().await;
    let mut buf = [0u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_millis(800), stream.read(&mut buf)).await,
        Ok(Ok(n)) if n > 0 && std::str::from_utf8(&buf[..n]).unwrap_or("").contains("200 OK")
    )
}

async fn raw_http_get_body(port: u16, path: &str) -> Option<String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(addr)).await
    else {
        return None;
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).await.is_err() {
        return None;
    }
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(1200), stream.read_to_end(&mut raw)).await;
    let text = String::from_utf8(raw).ok()?;
    let (_, body) = text.split_once("\r\n\r\n")?;
    Some(body.to_string())
}

fn detect_local_preferred_ipv4() -> Option<String> {
    let addrs = if_addrs::get_if_addrs().ok()?;
    let mut fallback: Option<String> = None;
    for iface in addrs {
        if iface.is_loopback() {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            if is_apipa_ipv4(v4.ip) {
                return Some(v4.ip.to_string());
            }
            if fallback.is_none() {
                fallback = Some(v4.ip.to_string());
            }
        }
    }
    fallback
}

async fn resolve_cli_text_target(raw_target: &str) -> Result<SocketAddr, String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err("Missing --to target".to_string());
    }
    let (host_part, explicit_port) = if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h, Some(port))
        } else {
            (trimmed, None)
        }
    } else {
        (trimmed, None)
    };
    let port = explicit_port.unwrap_or(9092);

    let local_ip = detect_local_preferred_ipv4();
    if let Ok(ip) = resolve_peer_address_input(host_part, local_ip.as_deref()) {
        return Ok(SocketAddr::new(IpAddr::V4(ip), port));
    }

    // Lookup hostname from already-running local WireDrop instance without binding ports 9090/9091/9092.
    if let Ok(raw) = std::fs::read_to_string(instance_lock_path()) {
        if let Ok(lock) = serde_json::from_str::<InstanceLock>(&raw) {
            if let Some(body) = raw_http_get_body(lock.port, "/api/state").await {
                if let Ok(snap) = serde_json::from_str::<serde_json::Value>(&body) {
                    if let Some(peers) = snap.get("peers").and_then(|v| v.as_array()) {
                        for p in peers {
                            let hn = p.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
                            if hn.eq_ignore_ascii_case(host_part) {
                                if let Some(ip_str) = p.get("ip").and_then(|v| v.as_str()) {
                                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                                        let tcp_port = p
                                            .get("tcp_port")
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(port as u64)
                                            as u16;
                                        return Ok(SocketAddr::new(ip, explicit_port.unwrap_or(tcp_port)));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Err(format!(
        "Could not resolve target '{raw_target}' to an IPv4 address, #short-code, or known peer hostname"
    ))
}

async fn run_cli_text_mode(opts: CliOptions) -> i32 {
    let target = match opts.to_target {
        Some(t) => t,
        None => {
            eprintln!("Error: --text requires --to <IP_OR_CODE_OR_HOST>");
            return 1;
        }
    };

    let message = match opts.text_message {
        Some(m) => m,
        None => {
            let mut buf = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
                eprintln!("Failed reading stdin: {e}");
                return 1;
            }
            buf
        }
    };

    if message.is_empty() {
        eprintln!("Error: message cannot be empty");
        return 1;
    }

    let peer_addr = match resolve_cli_text_target(&target).await {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };

    match send_text_to_peer(None, peer_addr, detect_hostname(), message, opts.pin).await {
        Ok(()) => {
            println!("Sent text drop to {peer_addr}");
            0
        }
        Err(e) => {
            eprintln!("Failed sending text drop: {e}");
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let opts = match parse_cli_args() {
        Ok(o) => o,
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(2);
        }
    };

    // Execute --text CLI mode BEFORE single-instance handoff and WITHOUT binding ports 9090/9091/9092.
    if opts.text_mode {
        let code = run_cli_text_mode(opts).await;
        std::process::exit(code);
    }

    // Upgrade-aware single-instance handoff via %TEMP%\wiredrop-instance.json
    if let Ok(raw) = std::fs::read_to_string(instance_lock_path()) {
        if let Ok(lock) = serde_json::from_str::<InstanceLock>(&raw) {
            if probe_existing_instance(lock.port).await {
                let (cur_path, cur_mtime) = current_exe_fingerprint();
                let same_binary = !cur_path.is_empty()
                    && cur_mtime > 0
                    && lock.exe_path.eq_ignore_ascii_case(&cur_path)
                    && lock.exe_modified_unix_secs == cur_mtime;

                if same_binary {
                    if !opts.send_paths.is_empty() {
                        if let Ok(body) =
                            serde_json::to_vec(&serde_json::json!({ "paths": opts.send_paths }))
                        {
                            let _ = raw_http_post_json(lock.port, "/api/ui/stage-paths", &body).await;
                        }
                    }
                    let existing_url = format!("http://127.0.0.1:{}", lock.port);
                    println!("WireDrop is already running at {existing_url}");
                    if !opts.no_browser {
                        launch_app_window(&existing_url);
                    }
                    return;
                }

                println!(
                    "Replacing older WireDrop instance (PID {}) on port {}...",
                    lock.pid, lock.port
                );
                request_existing_shutdown(lock.port).await;
                let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
                while tokio::time::Instant::now() < deadline {
                    if !probe_existing_instance(lock.port).await {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    let state = AppState::new(default_receive_dir());
    wiredrop::storage::load_persisted_state(&state).await;

    if let Some(dir) = opts.receive_dir {
        *state.receive_dir.write().await = dir;
    }
    if let Some(auto) = opts.auto_accept {
        state.auto_accept.store(auto, Ordering::Relaxed);
    }
    if let Some(bind_all) = opts.bind_all {
        state.bind_all_mode_a.store(bind_all, Ordering::Relaxed);
    }
    if !opts.send_paths.is_empty() {
        *state.staged_paths.write().await = opts.send_paths;
    }

    // Background 24h .wiredrop.part cleanup sweep on startup.
    {
        let sweep_dir = state.receive_dir.read().await.clone();
        tokio::task::spawn_blocking(move || {
            let _ = wiredrop::storage::cleanup_stale_part_files_sync(
                &sweep_dir,
                Some(Duration::from_secs(24 * 3600)),
            );
        });
    }

    for (idx, share_path) in opts.shares.into_iter().enumerate() {
        if to_windows_long_path(&share_path).exists() {
            let name = share_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| share_path.to_string_lossy().into_owned());
            let stats = scan_folder_sync(&share_path).ok();
            let mut shares = state.shared_folders.write().await;
            shares.push(SharedFolder {
                id: format!("cli-share-{idx}"),
                name,
                path: share_path.to_string_lossy().into_owned(),
                total_files: stats.as_ref().map(|s| s.total_files).unwrap_or(0),
                total_bytes: stats.as_ref().map(|s| s.total_bytes).unwrap_or(0),
                scanning: false,
            });
        }
    }

    let net_status = refresh_network_status(&state, true).await;

    let lid_state = Arc::clone(&state);
    tokio::spawn(async move {
        let sleeps = tokio::task::spawn_blocking(check_lid_close_sleeps_on_ac)
            .await
            .unwrap_or(false);
        lid_state.lid_close_sleeps.store(sleeps, Ordering::Relaxed);
    });

    if !opts.no_browser {
        let autofix_state = Arc::clone(&state);
        tokio::spawn(async move {
            maybe_run_startup_autofix(&autofix_state).await;
        });
    }

    let ui_listener = match TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind local control UI server: {e}");
            std::process::exit(1);
        }
    };
    let local_port = ui_listener.local_addr().map(|a| a.port()).unwrap_or(0);
    state.local_ui_port.store(local_port, Ordering::Relaxed);
    write_instance_lock(local_port);

    let local_url = format!("http://127.0.0.1:{local_port}");
    println!("WireDrop started ({})", state.hostname);
    println!("  Control UI:   {local_url}");
    if let Some(ref mode_a_url) = net_status.mode_a_url {
        println!("  Mode A HTTP:  {mode_a_url}");
    } else {
        println!("  Mode A HTTP:  listening on {}:{}", net_status.mode_a_bind_ip, state.mode_a_port);
    }
    println!("  Discovery:    UDP {}", state.discovery_port);
    println!("  Mode B Wire:  TCP {}", state.mode_b_port);
    println!("  Status:       {}", net_status.status_label.replace('—', "-").replace('•', "|"));
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let discovery_handle = tokio::spawn(run_discovery_service(
        Arc::clone(&state),
        state.shutdown_tx.subscribe(),
    ));
    let mode_b_handle = tokio::spawn(run_mode_b_receiver(
        Arc::clone(&state),
        state.shutdown_tx.subscribe(),
    ));
    let mode_a_handle = tokio::spawn(run_mode_a_server(
        Arc::clone(&state),
        state.shutdown_tx.subscribe(),
    ));
    let queue_handle = tokio::spawn(run_queue_worker(
        Arc::clone(&state),
        state.shutdown_tx.subscribe(),
    ));

    let shutdown_tx = state.shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });

    if !opts.no_browser {
        launch_app_window(&local_url);
    }

    let mut ui_shutdown_rx = state.shutdown_tx.subscribe();
    let ui_router = build_local_router(Arc::clone(&state));
    let server = axum::serve(ui_listener, ui_router).with_graceful_shutdown(async move {
        loop {
            if *ui_shutdown_rx.borrow() {
                break;
            }
            if ui_shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    });

    if let Err(e) = server.await {
        eprintln!("Control UI server error: {e}");
    }

    let _ = state.shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = tokio::join!(discovery_handle, mode_b_handle, mode_a_handle, queue_handle);
    })
    .await;
    wiredrop::storage::save_config(&state).await;
    wiredrop::storage::save_queue(&state).await;
    cleanup_instance_lock();
}

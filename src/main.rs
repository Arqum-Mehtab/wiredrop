use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wiredrop::network::{maybe_run_startup_autofix, refresh_network_status, run_discovery_service};
use wiredrop::power::check_lid_close_sleeps_on_ac;
use wiredrop::protocol::{default_receive_dir, AppState, SharedFolder};
use wiredrop::transfer::{
    run_mode_b_receiver, run_queue_worker, scan_folder_sync, to_windows_long_path,
};
use wiredrop::web::{build_local_router, run_mode_a_server};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct CliOptions {
    no_browser: bool,
    auto_accept: bool,
    bind_all: bool,
    receive_dir: Option<PathBuf>,
    shares: Vec<PathBuf>,
}

fn parse_cli_args() -> Result<CliOptions, String> {
    let mut opts = CliOptions {
        no_browser: false,
        auto_accept: false,
        bind_all: false,
        receive_dir: None,
        shares: Vec::new(),
    };

    let mut args = std::env::args().skip(1);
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
                       --auto-accept         Automatically accept incoming Mode B transfers\n\
                       --bind-all            Bind Mode A HTTP server to 0.0.0.0:9090\n\
                       -h, --help            Print help information",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            "--no-browser" | "--headless" => opts.no_browser = true,
            "--auto-accept" => opts.auto_accept = true,
            "--bind-all" => opts.bind_all = true,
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

#[tokio::main]
async fn main() {
    let opts = match parse_cli_args() {
        Ok(o) => o,
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(2);
        }
    };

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

    let receive_dir = opts.receive_dir.unwrap_or_else(default_receive_dir);
    let state = AppState::new(receive_dir);
    state
        .auto_accept
        .store(opts.auto_accept, Ordering::Relaxed);
    state
        .bind_all_mode_a
        .store(opts.bind_all, Ordering::Relaxed);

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
    cleanup_instance_lock();
}

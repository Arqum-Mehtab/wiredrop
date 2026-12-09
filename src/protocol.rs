use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{oneshot, watch, Mutex, Notify, RwLock};

pub const MODE_A_HTTP_PORT: u16 = 9090;
pub const DISCOVERY_UDP_PORT: u16 = 9091;
pub const MODE_B_TCP_PORT: u16 = 9092;

pub const IO_BUFFER_SIZE: usize = 1024 * 1024;
pub const DUPLEX_BUFFER_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;

pub const IDLE_IO_TIMEOUT_SECS: u64 = 20;
pub const RECONNECT_RETRY_INTERVAL_SECS: u64 = 4;
pub const RECONNECT_MAX_DURATION_SECS: u64 = 600;
pub const RESUME_TOKEN_TTL_MS: u64 = 30 * 60 * 1000;

pub const DISCOVERY_INTERVAL_SECS: u64 = 2;
pub const PEER_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictMode {
    SkipIdentical,
    Overwrite,
}

impl Default for ConflictMode {
    fn default() -> Self {
        Self::SkipIdentical
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    pub rel_path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestResponse {
    pub needed_files: Vec<String>,
    pub already_present_files: u64,
    pub already_present_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferHeader {
    pub transfer_id: String,
    pub sender_hostname: String,
    pub folder_name: String,
    pub total_bytes: u64,
    pub total_files: u64,
    pub conflict_mode: ConflictMode,
    #[serde(default)]
    pub resume_token: Option<String>,
    #[serde(default)]
    pub has_manifest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferDecision {
    pub accepted: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferResult {
    pub ok: bool,
    pub files_written: u64,
    pub files_skipped: u64,
    pub bytes_written: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryBeacon {
    pub instance_id: String,
    pub hostname: String,
    pub ip: String,
    pub tcp_port: u16,
    pub http_port: u16,
    pub interface_name: String,
    pub is_apipa: bool,
    pub auto_accept: bool,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub instance_id: String,
    pub hostname: String,
    pub ip: String,
    pub tcp_port: u16,
    pub http_port: u16,
    pub interface_name: String,
    pub is_apipa: bool,
    pub auto_accept: bool,
    pub manual: bool,
    pub last_seen_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedFolder {
    pub id: String,
    pub name: String,
    pub path: String,
    pub total_files: u64,
    pub total_bytes: u64,
    pub scanning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub description: String,
    pub ip: String,
    pub netmask: String,
    pub broadcast: String,
    pub interface_type: String,
    pub is_apipa: bool,
    pub is_ethernet: bool,
    pub is_wifi: bool,
    pub is_virtual: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub selected_ip: Option<String>,
    pub selected_interface: Option<String>,
    pub preferred_ip: Option<String>,
    pub mode_a_bind_ip: String,
    pub mode_a_url: Option<String>,
    pub is_apipa: bool,
    pub wifi_only: bool,
    pub ethernet_profile_private: Option<bool>,
    pub firewall_rules_present: Option<bool>,
    pub ready: bool,
    pub status_level: String,
    pub status_label: String,
    pub discovery_error: Option<String>,
    pub interfaces: Vec<NetworkInterfaceInfo>,
}

impl Default for NetworkStatus {
    fn default() -> Self {
        Self {
            selected_ip: None,
            selected_interface: None,
            preferred_ip: None,
            mode_a_bind_ip: "0.0.0.0".to_string(),
            mode_a_url: None,
            is_apipa: false,
            wifi_only: false,
            ethernet_profile_private: None,
            firewall_rules_present: None,
            ready: false,
            status_level: "amber".to_string(),
            status_label: "Detecting network adapters...".to_string(),
            discovery_error: None,
            interfaces: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Send,
    Receive,
    ModeADownload,
    ModeAUpload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPhase {
    WaitingAccept,
    Scanning,
    Active,
    Reconnecting,
    Completed,
    Failed,
    Declined,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub phase: TransferPhase,
    pub peer_label: String,
    pub folder_name: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u64,
    pub files_skipped: u64,
    pub total_files: u64,
    pub current_file: String,
    pub speed_mbps: f64,
    pub eta_seconds: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingIncomingInfo {
    pub transfer_id: String,
    pub sender_hostname: String,
    pub sender_ip: String,
    pub folder_name: String,
    pub total_bytes: u64,
    pub total_files: u64,
    pub conflict_mode: ConflictMode,
    pub received_at_unix_ms: u64,
}

pub struct PendingIncomingEntry {
    pub info: PendingIncomingInfo,
    pub responder: oneshot::Sender<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedFolderItem {
    pub id: String,
    pub peer_id: String,
    pub peer_label: String,
    pub peer_ip: String,
    pub peer_port: u16,
    pub folder_path: String,
    pub folder_name: String,
    pub total_files: u64,
    pub total_bytes: u64,
    pub conflict_mode: ConflictMode,
    #[serde(default)]
    pub resume_token: String,
    pub added_at_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub network: NetworkStatus,
    pub peers: Vec<PeerInfo>,
    pub pending_incoming: Vec<PendingIncomingInfo>,
    pub queue: Vec<QueuedFolderItem>,
    pub active_transfers: Vec<TransferProgress>,
    pub recent_transfers: Vec<TransferProgress>,
    pub shared_folders: Vec<SharedFolder>,
    pub receive_dir: String,
    pub auto_accept: bool,
    pub bind_all_mode_a: bool,
    pub lid_close_sleeps: bool,
    pub auto_fix_last_error: Option<String>,
}

#[derive(Debug)]
struct SpeedTracker {
    started_at: Instant,
    last_sample_at: Instant,
    last_sample_bytes: u64,
    baseline_bytes: u64,
    ema_bytes_per_sec: f64,
}

impl SpeedTracker {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            last_sample_at: now,
            last_sample_bytes: 0,
            baseline_bytes: 0,
            ema_bytes_per_sec: 0.0,
        }
    }
}

pub struct ActiveTransferState {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub peer_label: String,
    pub folder_name: String,
    pub total_bytes: AtomicU64,
    pub total_files: AtomicU64,
    pub bytes_transferred: AtomicU64,
    pub files_completed: AtomicU64,
    pub files_skipped: AtomicU64,
    pub cancelled: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    phase: Mutex<TransferPhase>,
    current_file: Mutex<String>,
    error: Mutex<Option<String>>,
    speed: Mutex<SpeedTracker>,
}

impl ActiveTransferState {
    pub fn new(
        transfer_id: String,
        direction: TransferDirection,
        phase: TransferPhase,
        peer_label: String,
        folder_name: String,
        total_bytes: u64,
        total_files: u64,
    ) -> Self {
        let (cancel_tx, _) = watch::channel(false);
        Self {
            transfer_id,
            direction,
            peer_label,
            folder_name,
            total_bytes: AtomicU64::new(total_bytes),
            total_files: AtomicU64::new(total_files),
            bytes_transferred: AtomicU64::new(0),
            files_completed: AtomicU64::new(0),
            files_skipped: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            cancel_tx,
            phase: Mutex::new(phase),
            current_file: Mutex::new(String::new()),
            error: Mutex::new(None),
            speed: Mutex::new(SpeedTracker::new()),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let _ = self.cancel_tx.send(true);
    }

    pub fn subscribe_cancel(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    pub async fn apply_resume_baseline(&self, skipped_files: u64, skipped_bytes: u64) {
        self.files_skipped.store(skipped_files, Ordering::Relaxed);
        self.files_completed.store(skipped_files, Ordering::Relaxed);
        self.bytes_transferred.store(skipped_bytes, Ordering::Relaxed);
        let mut tracker = self.speed.lock().await;
        let now = Instant::now();
        tracker.started_at = now;
        tracker.last_sample_at = now;
        tracker.last_sample_bytes = skipped_bytes;
        tracker.baseline_bytes = skipped_bytes;
        tracker.ema_bytes_per_sec = 0.0;
    }

    pub async fn reset_progress_for_attempt(&self) {
        self.bytes_transferred.store(0, Ordering::Relaxed);
        self.files_completed.store(0, Ordering::Relaxed);
        self.files_skipped.store(0, Ordering::Relaxed);
        let mut tracker = self.speed.lock().await;
        let now = Instant::now();
        tracker.started_at = now;
        tracker.last_sample_at = now;
        tracker.last_sample_bytes = 0;
        tracker.baseline_bytes = 0;
        tracker.ema_bytes_per_sec = 0.0;
    }

    pub async fn set_phase(&self, phase: TransferPhase) {
        let mut guard = self.phase.lock().await;
        *guard = phase;
    }

    pub async fn set_current_file(&self, path: String) {
        let mut guard = self.current_file.lock().await;
        *guard = path;
    }

    pub fn try_set_current_file(&self, path: &str) {
        if let Ok(mut guard) = self.current_file.try_lock() {
            guard.clear();
            guard.push_str(path);
        }
    }

    pub async fn set_error(&self, err: String) {
        {
            let mut guard = self.error.lock().await;
            *guard = Some(err);
        }
        self.set_phase(TransferPhase::Failed).await;
    }

    pub async fn set_reconnect_status(&self, msg: String) {
        {
            let mut guard = self.error.lock().await;
            *guard = Some(msg);
        }
        self.set_phase(TransferPhase::Reconnecting).await;
    }

    pub async fn clear_error(&self) {
        let mut guard = self.error.lock().await;
        *guard = None;
    }

    pub fn add_bytes(&self, n: u64) {
        self.bytes_transferred.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_files_completed(&self) {
        self.files_completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_files_skipped(&self) {
        self.files_skipped.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn snapshot(&self) -> TransferProgress {
        let bytes = self.bytes_transferred.load(Ordering::Relaxed);
        let total_bytes = self.total_bytes.load(Ordering::Relaxed);
        let files_completed = self.files_completed.load(Ordering::Relaxed);
        let files_skipped = self.files_skipped.load(Ordering::Relaxed);
        let total_files = self.total_files.load(Ordering::Relaxed);
        let phase = *self.phase.lock().await;
        let current_file = self.current_file.lock().await.clone();
        let error = self.error.lock().await.clone();

        let (speed_mbps, eta_seconds) = if matches!(phase, TransferPhase::Reconnecting) {
            (0.0, None)
        } else {
            let mut tracker = self.speed.lock().await;
            let now = Instant::now();
            let dt = now.duration_since(tracker.last_sample_at).as_secs_f64();
            if dt >= 0.15 {
                let delta_bytes = bytes.saturating_sub(tracker.last_sample_bytes) as f64;
                let instant_bps = delta_bytes / dt;
                if tracker.ema_bytes_per_sec <= 0.0 {
                    tracker.ema_bytes_per_sec = instant_bps;
                } else {
                    tracker.ema_bytes_per_sec =
                        tracker.ema_bytes_per_sec * 0.6 + instant_bps * 0.4;
                }
                tracker.last_sample_at = now;
                tracker.last_sample_bytes = bytes;
            }
            let transferred_this_session = bytes.saturating_sub(tracker.baseline_bytes);
            let effective_bps = if matches!(phase, TransferPhase::Completed) {
                let total_secs = now.duration_since(tracker.started_at).as_secs_f64().max(0.001);
                transferred_this_session as f64 / total_secs
            } else if tracker.ema_bytes_per_sec > 0.0 {
                tracker.ema_bytes_per_sec
            } else {
                let total_secs = now.duration_since(tracker.started_at).as_secs_f64().max(0.001);
                transferred_this_session as f64 / total_secs
            };
            let mbps = effective_bps / (1024.0 * 1024.0);
            let eta = if matches!(phase, TransferPhase::Active)
                && total_bytes > bytes
                && effective_bps > 1024.0
            {
                Some(((total_bytes - bytes) as f64 / effective_bps).ceil() as u64)
            } else if matches!(phase, TransferPhase::Completed) {
                Some(0)
            } else {
                None
            };
            (mbps, eta)
        };

        TransferProgress {
            transfer_id: self.transfer_id.clone(),
            direction: self.direction,
            phase,
            peer_label: self.peer_label.clone(),
            folder_name: self.folder_name.clone(),
            bytes_transferred: bytes,
            total_bytes,
            files_completed,
            files_skipped,
            total_files,
            current_file,
            speed_mbps,
            eta_seconds,
            error,
        }
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn generate_id(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    format!("{prefix}-{pid}-{seq}-{:x}", ts & 0xFFFF_FFFF)
}

pub fn default_receive_dir() -> PathBuf {
    if let Some(user_profile) = std::env::var_os("USERPROFILE") {
        return PathBuf::from(user_profile).join("Downloads").join("WireDrop");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join("Downloads").join("WireDrop");
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("WireDrop_Received")
}

pub fn detect_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "WireDrop-PC".to_string())
}

pub struct AppState {
    pub instance_id: String,
    pub hostname: String,
    pub local_ui_port: AtomicU16,
    pub mode_a_port: u16,
    pub discovery_port: u16,
    pub mode_b_port: u16,
    pub receive_dir: RwLock<PathBuf>,
    pub auto_accept: AtomicBool,
    pub bind_all_mode_a: AtomicBool,
    pub preferred_interface_ip: RwLock<Option<String>>,
    pub shared_folders: RwLock<Vec<SharedFolder>>,
    pub peers: RwLock<HashMap<String, PeerInfo>>,
    pub network_status: RwLock<NetworkStatus>,
    pub pending_incoming: Mutex<HashMap<String, PendingIncomingEntry>>,
    pub accepted_resume_tokens: Mutex<HashMap<String, u64>>,
    pub send_queue: Mutex<Vec<QueuedFolderItem>>,
    pub queue_notify: Notify,
    pub active_transfers: RwLock<HashMap<String, Arc<ActiveTransferState>>>,
    pub recent_transfers: RwLock<Vec<TransferProgress>>,
    pub discovery_error: RwLock<Option<String>>,
    pub auto_fix_attempted: AtomicBool,
    pub auto_fix_last_error: Mutex<Option<String>>,
    pub lid_close_sleeps: AtomicBool,
    pub sse_clients: AtomicUsize,
    pub ever_had_ui_client: AtomicBool,
    pub mode_a_rebind_tx: watch::Sender<String>,
    pub shutdown_tx: watch::Sender<bool>,
}

impl AppState {
    pub fn new(receive_dir: PathBuf) -> Arc<Self> {
        let (mode_a_rebind_tx, _) = watch::channel("0.0.0.0".to_string());
        let (shutdown_tx, _) = watch::channel(false);
        Arc::new(Self {
            instance_id: generate_id("wd"),
            hostname: detect_hostname(),
            local_ui_port: AtomicU16::new(0),
            mode_a_port: MODE_A_HTTP_PORT,
            discovery_port: DISCOVERY_UDP_PORT,
            mode_b_port: MODE_B_TCP_PORT,
            receive_dir: RwLock::new(receive_dir),
            auto_accept: AtomicBool::new(false),
            bind_all_mode_a: AtomicBool::new(false),
            preferred_interface_ip: RwLock::new(None),
            shared_folders: RwLock::new(Vec::new()),
            peers: RwLock::new(HashMap::new()),
            network_status: RwLock::new(NetworkStatus::default()),
            pending_incoming: Mutex::new(HashMap::new()),
            accepted_resume_tokens: Mutex::new(HashMap::new()),
            send_queue: Mutex::new(Vec::new()),
            queue_notify: Notify::new(),
            active_transfers: RwLock::new(HashMap::new()),
            recent_transfers: RwLock::new(Vec::new()),
            discovery_error: RwLock::new(None),
            auto_fix_attempted: AtomicBool::new(false),
            auto_fix_last_error: Mutex::new(None),
            lid_close_sleeps: AtomicBool::new(false),
            sse_clients: AtomicUsize::new(0),
            ever_had_ui_client: AtomicBool::new(false),
            mode_a_rebind_tx,
            shutdown_tx,
        })
    }

    pub async fn register_active_transfer(
        &self,
        transfer: Arc<ActiveTransferState>,
    ) -> Arc<ActiveTransferState> {
        let mut active = self.active_transfers.write().await;
        active.insert(transfer.transfer_id.clone(), Arc::clone(&transfer));
        transfer
    }

    pub async fn finish_active_transfer(&self, transfer_id: &str) {
        let removed = {
            let mut active = self.active_transfers.write().await;
            active.remove(transfer_id)
        };
        if let Some(t) = removed {
            let snap = t.snapshot().await;
            let mut recent = self.recent_transfers.write().await;
            recent.insert(0, snap);
            recent.truncate(30);
        }
    }

    pub async fn telemetry_snapshot(&self) -> TelemetrySnapshot {
        let network = self.network_status.read().await.clone();

        let now = now_unix_ms();
        let peers = {
            let guard = self.peers.read().await;
            let mut list: Vec<PeerInfo> = guard
                .values()
                .filter(|p| {
                    p.manual || now.saturating_sub(p.last_seen_unix_ms) <= PEER_TIMEOUT_SECS * 1000
                })
                .cloned()
                .collect();
            list.sort_by(|a, b| b.is_apipa.cmp(&a.is_apipa).then(a.hostname.cmp(&b.hostname)));
            list
        };

        let pending_incoming = {
            let guard = self.pending_incoming.lock().await;
            let mut list: Vec<PendingIncomingInfo> =
                guard.values().map(|e| e.info.clone()).collect();
            list.sort_by_key(|p| p.received_at_unix_ms);
            list
        };

        let queue = self.send_queue.lock().await.clone();

        let active_handles: Vec<Arc<ActiveTransferState>> = {
            let guard = self.active_transfers.read().await;
            guard.values().cloned().collect()
        };
        let mut active_transfers = Vec::with_capacity(active_handles.len());
        for handle in active_handles {
            active_transfers.push(handle.snapshot().await);
        }

        let recent_transfers = self.recent_transfers.read().await.clone();
        let shared_folders = self.shared_folders.read().await.clone();
        let receive_dir = self.receive_dir.read().await.to_string_lossy().into_owned();
        let auto_fix_last_error = self.auto_fix_last_error.lock().await.clone();

        TelemetrySnapshot {
            network,
            peers,
            pending_incoming,
            queue,
            active_transfers,
            recent_transfers,
            shared_folders,
            receive_dir,
            auto_accept: self.auto_accept.load(Ordering::Relaxed),
            bind_all_mode_a: self.bind_all_mode_a.load(Ordering::Relaxed),
            lid_close_sleeps: self.lid_close_sleeps.load(Ordering::Relaxed),
            auto_fix_last_error,
        }
    }
}

use crate::protocol::{
    AppState, AutoAcceptMode, ConflictMode, FavoritePeer, QueuedFolderItem, TransferProgress,
    default_receive_dir,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub const CONFIG_FILENAME: &str = "wiredrop-config.json";
pub const QUEUE_FILENAME: &str = "wiredrop-queue.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedConfig {
    pub receive_dir: String,
    pub conflict_mode: ConflictMode,
    pub auto_accept_mode: AutoAcceptMode,
    pub favorites: Vec<FavoritePeer>,
    pub pin_hash: Option<String>,
    pub bandwidth_limit_mbps: u64,
    pub enable_zstd: bool,
    pub verify_blake3: bool,
    pub ignore_os_junk: bool,
    pub skip_locked_files: bool,
    pub preferred_interface_ip: Option<String>,
    pub sound_enabled: bool,
}

impl Default for PersistedConfig {
    fn default() -> Self {
        Self {
            receive_dir: default_receive_dir().to_string_lossy().into_owned(),
            conflict_mode: ConflictMode::SkipIdentical,
            auto_accept_mode: AutoAcceptMode::Ask,
            favorites: Vec::new(),
            pin_hash: None,
            bandwidth_limit_mbps: 0,
            enable_zstd: false,
            verify_blake3: false,
            ignore_os_junk: true,
            skip_locked_files: true,
            preferred_interface_ip: None,
            sound_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedQueue {
    pub queue: Vec<QueuedFolderItem>,
    pub recent_transfers: Vec<TransferProgress>,
}

pub fn resolve_storage_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if exe_dir.join("portable.flag").exists() {
                return exe_dir.to_path_buf();
            }
        }
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("WireDrop");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config").join("wiredrop");
    }
    std::env::temp_dir().join("WireDrop")
}

pub fn hash_pin(pin: &str) -> String {
    let salted = format!("wiredrop-pin-v1:{pin}");
    blake3::hash(salted.as_bytes()).to_hex().to_string()
}

pub fn atomic_write_json<T: Serialize>(path: &Path, val: &T) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = {
        let mut os = path.as_os_str().to_os_string();
        os.push(".tmp");
        PathBuf::from(os)
    };
    let json = serde_json::to_vec_pretty(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&json)?;
        f.flush()?;
        f.sync_all()?;
    }
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(path);
        fs::rename(&tmp_path, path)?;
    }
    Ok(())
}

pub async fn save_config_to_dir(state: &Arc<AppState>, dir: &Path) -> io::Result<()> {
    let cfg = PersistedConfig {
        receive_dir: state.receive_dir.read().await.to_string_lossy().into_owned(),
        conflict_mode: *state.default_conflict_mode.read().await,
        auto_accept_mode: *state.auto_accept_mode.read().await,
        favorites: state.favorites.read().await.clone(),
        pin_hash: state.pin_hash.read().await.clone(),
        bandwidth_limit_mbps: state.bandwidth_limit_mbps.load(Ordering::Relaxed),
        enable_zstd: state.enable_zstd.load(Ordering::Relaxed),
        verify_blake3: state.verify_blake3.load(Ordering::Relaxed),
        ignore_os_junk: state.ignore_os_junk.load(Ordering::Relaxed),
        skip_locked_files: state.skip_locked_files.load(Ordering::Relaxed),
        preferred_interface_ip: state.preferred_interface_ip.read().await.clone(),
        sound_enabled: state.sound_enabled.load(Ordering::Relaxed),
    };
    let path = dir.join(CONFIG_FILENAME);
    tokio::task::spawn_blocking(move || atomic_write_json(&path, &cfg))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
}

pub async fn save_queue_to_dir(state: &Arc<AppState>, dir: &Path) -> io::Result<()> {
    let pq = PersistedQueue {
        queue: state.send_queue.lock().await.clone(),
        recent_transfers: state.recent_transfers.read().await.clone(),
    };
    let path = dir.join(QUEUE_FILENAME);
    tokio::task::spawn_blocking(move || atomic_write_json(&path, &pq))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
}

pub async fn save_config(state: &Arc<AppState>) {
    let dir = resolve_storage_dir();
    let _ = save_config_to_dir(state, &dir).await;
}

pub async fn save_queue(state: &Arc<AppState>) {
    let dir = resolve_storage_dir();
    let _ = save_queue_to_dir(state, &dir).await;
}

pub async fn load_persisted_state_from_dir(state: &Arc<AppState>, dir: &Path) {
    let cfg_path = dir.join(CONFIG_FILENAME);
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(cfg) = serde_json::from_str::<PersistedConfig>(&raw) {
            if !cfg.receive_dir.trim().is_empty() {
                *state.receive_dir.write().await = PathBuf::from(&cfg.receive_dir);
            }
            *state.default_conflict_mode.write().await = cfg.conflict_mode;
            *state.auto_accept_mode.write().await = cfg.auto_accept_mode;
            state.auto_accept.store(
                matches!(cfg.auto_accept_mode, AutoAcceptMode::AllWired),
                Ordering::Relaxed,
            );
            *state.favorites.write().await = cfg.favorites;
            *state.pin_hash.write().await = cfg.pin_hash;
            state
                .bandwidth_limit_mbps
                .store(cfg.bandwidth_limit_mbps, Ordering::Relaxed);
            state.enable_zstd.store(cfg.enable_zstd, Ordering::Relaxed);
            state
                .verify_blake3
                .store(cfg.verify_blake3, Ordering::Relaxed);
            state
                .ignore_os_junk
                .store(cfg.ignore_os_junk, Ordering::Relaxed);
            state
                .skip_locked_files
                .store(cfg.skip_locked_files, Ordering::Relaxed);
            *state.preferred_interface_ip.write().await = cfg.preferred_interface_ip;
            state
                .sound_enabled
                .store(cfg.sound_enabled, Ordering::Relaxed);
        }
    }

    let queue_path = dir.join(QUEUE_FILENAME);
    if let Ok(raw) = fs::read_to_string(&queue_path) {
        if let Ok(pq) = serde_json::from_str::<PersistedQueue>(&raw) {
            let has_pending = !pq.queue.is_empty();
            *state.send_queue.lock().await = pq.queue;
            *state.recent_transfers.write().await = pq.recent_transfers;
            if has_pending {
                // Start paused after an interrupted session so the user intentionally resumes
                state.queue_paused.store(true, Ordering::SeqCst);
            }
        }
    }
}

pub async fn load_persisted_state(state: &Arc<AppState>) {
    let dir = resolve_storage_dir();
    load_persisted_state_from_dir(state, &dir).await;
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
}

/// Returns free disk bytes available to caller for `path` (walking up to the nearest
/// existing ancestor directory).
pub fn available_disk_space_bytes(path: &Path) -> Option<u64> {
    let mut existing = None;
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if anc.exists() {
            existing = Some(anc.to_path_buf());
            break;
        }
    }
    let dir = existing?;

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok != 0 {
            Some(free_avail)
        } else {
            None
        }
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        None
    }
}

/// Recursively deletes `.wiredrop.part` files under `root`. If `max_age` is `Some`, only
/// deletes files older than `max_age`. Returns `(deleted_count, reclaimed_bytes)`.
pub fn cleanup_stale_part_files_sync(root: &Path, max_age: Option<Duration>) -> (u64, u64) {
    if !root.exists() {
        return (0, 0);
    }
    let now = SystemTime::now();
    let mut deleted = 0u64;
    let mut reclaimed = 0u64;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".wiredrop.part") {
                    continue;
                }
                if let Some(limit) = max_age {
                    let is_old = md
                        .modified()
                        .ok()
                        .and_then(|m| now.duration_since(m).ok())
                        .map(|age| age >= limit)
                        .unwrap_or(false);
                    if !is_old {
                        continue;
                    }
                }
                let size = md.len();
                if fs::remove_file(&p).is_ok() {
                    deleted += 1;
                    reclaimed += size;
                }
            }
        }
    }

    (deleted, reclaimed)
}

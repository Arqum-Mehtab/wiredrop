use crate::power::KeepAwakeGuard;
use crate::protocol::{
    ActiveTransferState, AppState, AutoAcceptMode, ConflictMode, FileChecksum, IncomingDecision,
    ManifestFile, ManifestResponse, PayloadKind, PendingIncomingEntry, PendingIncomingInfo,
    QueuedFolderItem, ReceivedClip, TextPayload, TransferDecision, TransferDirection,
    TransferHeader, TransferPhase, TransferResult, DUPLEX_BUFFER_SIZE, IDLE_IO_TIMEOUT_SECS,
    IO_BUFFER_SIZE, MAX_HEADER_BYTES, MAX_MANIFEST_BYTES, MAX_TEXT_BYTES,
    RECONNECT_MAX_DURATION_SECS, RECONNECT_RETRY_INTERVAL_SECS, RESUME_TOKEN_TTL_MS,
    SMALL_FILE_THRESHOLD, SOCKET_BUF_SIZE, TAR_CHUNK_SIZE, generate_id, now_unix_ms,
};
use socket2::{SockRef, TcpKeepalive};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};
use tar::{Archive, Builder, EntryType, Header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_util::io::SyncIoBridge;

#[derive(Debug, Clone)]
pub struct FolderStats {
    pub total_files: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ExtractStats {
    pub files_written: u64,
    pub files_skipped: u64,
    pub bytes_written: u64,
}

/// Bind a TCP listener exclusively on Windows (preventing port hijacking across instances),
/// while allowing `SO_REUSEADDR` on non-Windows platforms.
pub fn bind_reusable_tcp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// Enable `TCP_NODELAY`, TCP keepalive (10s idle, 3s interval), and 4 MB OS socket buffers
/// (best-effort) so transfers saturate gigabit links while detecting dead peers quickly.
pub fn configure_tcp_keepalive(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
    let _ = sock_ref.set_send_buffer_size(SOCKET_BUF_SIZE);
    let _ = sock_ref.set_recv_buffer_size(SOCKET_BUF_SIZE);
}

/// Open a source file with sequential read-ahead hint (`FILE_FLAG_SEQUENTIAL_SCAN`) on Windows.
pub fn open_file_sequential(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

/// Return true if a filename is OS-generated junk that should optionally be ignored.
pub fn is_os_junk_name(name: &OsStr) -> bool {
    let s = name.to_string_lossy();
    s.eq_ignore_ascii_case("Thumbs.db")
        || s.eq_ignore_ascii_case(".DS_Store")
        || s.eq_ignore_ascii_case("desktop.ini")
        || s.starts_with("._")
}

/// Return true if an I/O error indicates a file locked/in-use by another Windows process or unreadable.
pub fn is_locked_file_error(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(32) | Some(33))
}

/// Convert a local filesystem path to a Windows extended-length `\\?\` path when long,
/// ensuring deep directory trees (>260 chars) succeed on Windows 10/11.
pub fn to_windows_long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(path)
        };
        let mut clean = PathBuf::new();
        for comp in abs.components() {
            match comp {
                Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                    clean.push(comp.as_os_str());
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    clean.pop();
                }
            }
        }
        let raw = clean.to_string_lossy();
        if raw.starts_with(r"\\?\") {
            return clean;
        }
        let normalized = raw.replace('/', r"\");
        if normalized.len() < 200 {
            return PathBuf::from(normalized);
        }
        if let Some(unc_tail) = normalized.strip_prefix(r"\\") {
            PathBuf::from(format!(r"\\?\UNC\{unc_tail}"))
        } else {
            PathBuf::from(format!(r"\\?\{normalized}"))
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

pub fn part_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".wiredrop.part");
    PathBuf::from(os)
}

/// Strictly validate and sanitize a relative path from an untrusted tar entry or HTTP upload.
/// Rejects `..` traversal, drive prefixes, UNC paths, absolute paths, NUL bytes, and invalid chars.
pub fn sanitize_relative_path(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("Path contains NUL byte".to_string());
    }
    let trimmed = raw.trim_matches(|c| c == '\r' || c == '\n');
    if trimmed.is_empty() {
        return Err("Empty path".to_string());
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(format!("Absolute path is forbidden: {trimmed}"));
    }

    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!("Drive prefix is forbidden: {trimmed}"));
    }

    let mut clean = PathBuf::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("Path traversal ('..') is forbidden: {trimmed}"));
        }
        if seg.contains(':') {
            return Err(format!("Colon in path segment is forbidden: {trimmed}"));
        }
        if seg
            .chars()
            .any(|c| (c as u32) < 0x20 || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(format!("Invalid character in path segment: {trimmed}"));
        }
        let trimmed_seg = seg.trim_end_matches([' ', '.']);
        if trimmed_seg.is_empty() || trimmed_seg == ".." {
            return Err(format!("Invalid path segment: {trimmed}"));
        }
        clean.push(seg);
    }

    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!("Non-normal path component in: {trimmed}"));
        }
    }

    Ok(clean)
}

fn metadata_mtime_secs(md: &fs::Metadata) -> u64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn apply_file_mtime(file: &File, mtime_secs: u64) {
    if mtime_secs > 0 {
        let ts = UNIX_EPOCH + Duration::from_secs(mtime_secs);
        let _ = file.set_modified(ts);
    }
}

/// Scan a directory (or single file) to compute file count and total payload bytes.
pub fn scan_folder_sync(root: &Path) -> io::Result<FolderStats> {
    scan_folder_cancellable_sync(root, false, None)
}

/// Cancellable directory scan supporting optional OS junk filtering.
pub fn scan_folder_cancellable_sync(
    root: &Path,
    ignore_os_junk: bool,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<FolderStats> {
    let long_root = to_windows_long_path(root);
    let meta = fs::symlink_metadata(&long_root)?;
    if meta.is_file() {
        return Ok(FolderStats {
            total_files: 1,
            total_bytes: meta.len(),
        });
    }
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Selected path is neither a file nor a directory",
        ));
    }

    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    let mut stack = vec![long_root];

    while let Some(dir) = stack.pop() {
        if let Some(t) = transfer {
            if t.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
            }
        }
        for entry_res in fs::read_dir(&dir)? {
            if let Some(t) = transfer {
                if t.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Transfer cancelled",
                    ));
                }
            }
            let entry = entry_res?;
            if ignore_os_junk && is_os_junk_name(&entry.file_name()) {
                continue;
            }
            let path = to_windows_long_path(&entry.path());
            let md = fs::symlink_metadata(&path)?;
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(path);
            } else if md.is_file() {
                total_files += 1;
                total_bytes += md.len();
            }
        }
    }

    Ok(FolderStats {
        total_files,
        total_bytes,
    })
}

pub fn path_to_tar_slash_string(p: &Path) -> String {
    let parts: Vec<String> = p
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    parts.join("/")
}

/// Walk `source_root` in parallel (up to 4 scoped threads) and collect a complete file manifest
/// (`rel_path`, `size`, `mtime_secs`), `rel_path -> fs_path` lookup map, and total byte count,
/// aborting promptly if `transfer.is_cancelled()`.
pub fn collect_manifest_sync(
    source_root: &Path,
    archive_root_name: &str,
    ignore_os_junk: bool,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<(Vec<ManifestFile>, HashMap<String, PathBuf>, u64)> {
    let clean_root_name = sanitize_relative_path(archive_root_name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if clean_root_name.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Folder name cannot be empty",
        ));
    }

    let long_source = to_windows_long_path(source_root);
    let root_meta = fs::symlink_metadata(&long_source)?;
    let mut files = Vec::new();
    let mut path_map = HashMap::new();

    if root_meta.is_file() {
        let size = root_meta.len();
        let rel = path_to_tar_slash_string(&clean_root_name);
        files.push(ManifestFile {
            rel_path: rel.clone(),
            size,
            mtime_secs: metadata_mtime_secs(&root_meta),
        });
        path_map.insert(rel, long_source);
        return Ok((files, path_map, size));
    }

    if !root_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Selected path is neither a file nor a directory",
        ));
    }

    let mut initial_subdirs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut total_bytes = 0u64;

    for entry_res in fs::read_dir(&long_source)? {
        if let Some(t) = transfer {
            if t.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
            }
        }
        let entry = entry_res?;
        if ignore_os_junk && is_os_junk_name(&entry.file_name()) {
            continue;
        }
        let child_fs = to_windows_long_path(&entry.path());
        let md = fs::symlink_metadata(&child_fs)?;
        if md.file_type().is_symlink() {
            continue;
        }
        let child_rel = clean_root_name.join(entry.file_name());
        if md.is_dir() {
            initial_subdirs.push((child_fs, child_rel));
        } else if md.is_file() {
            let len = md.len();
            let rel = path_to_tar_slash_string(&child_rel);
            total_bytes += len;
            files.push(ManifestFile {
                rel_path: rel.clone(),
                size: len,
                mtime_secs: metadata_mtime_secs(&md),
            });
            path_map.insert(rel, child_fs);
        }
    }

    if !initial_subdirs.is_empty() {
        let queue_len = initial_subdirs.len();
        let queue = Mutex::new(VecDeque::from(initial_subdirs));
        let worker_count = 4.min(queue_len).max(1);
        let cancelled = AtomicBool::new(false);
        let first_err: Mutex<Option<io::Error>> = Mutex::new(None);
        let results: Mutex<Vec<(Vec<ManifestFile>, Vec<(String, PathBuf)>, u64)>> =
            Mutex::new(Vec::new());

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    let mut local_files = Vec::new();
                    let mut local_paths = Vec::new();
                    let mut local_bytes = 0u64;
                    let mut local_stack = Vec::new();

                    loop {
                        if cancelled.load(Ordering::Acquire)
                            || transfer.map(|t| t.is_cancelled()).unwrap_or(false)
                        {
                            cancelled.store(true, Ordering::Release);
                            break;
                        }
                        let next_dir = match queue.lock() {
                            Ok(mut q) => q.pop_front(),
                            Err(_) => None,
                        };
                        let Some(start) = next_dir else {
                            break;
                        };
                        local_stack.push(start);
                        while let Some((dir_fs, dir_rel)) = local_stack.pop() {
                            if cancelled.load(Ordering::Acquire)
                                || transfer.map(|t| t.is_cancelled()).unwrap_or(false)
                            {
                                cancelled.store(true, Ordering::Release);
                                break;
                            }
                            let entries = match fs::read_dir(&dir_fs) {
                                Ok(e) => e,
                                Err(err) => {
                                    cancelled.store(true, Ordering::Release);
                                    if let Ok(mut guard) = first_err.lock() {
                                        if guard.is_none() {
                                            *guard = Some(err);
                                        }
                                    }
                                    break;
                                }
                            };
                            let mut had_child = false;
                            for entry_res in entries {
                                if cancelled.load(Ordering::Acquire)
                                    || transfer.map(|t| t.is_cancelled()).unwrap_or(false)
                                {
                                    cancelled.store(true, Ordering::Release);
                                    break;
                                }
                                let entry = match entry_res {
                                    Ok(e) => e,
                                    Err(err) => {
                                        cancelled.store(true, Ordering::Release);
                                        if let Ok(mut guard) = first_err.lock() {
                                            if guard.is_none() {
                                                *guard = Some(err);
                                            }
                                        }
                                        break;
                                    }
                                };
                                if ignore_os_junk && is_os_junk_name(&entry.file_name()) {
                                    continue;
                                }
                                let child_fs = to_windows_long_path(&entry.path());
                                let md = match fs::symlink_metadata(&child_fs) {
                                    Ok(m) => m,
                                    Err(err) => {
                                        cancelled.store(true, Ordering::Release);
                                        if let Ok(mut guard) = first_err.lock() {
                                            if guard.is_none() {
                                                *guard = Some(err);
                                            }
                                        }
                                        break;
                                    }
                                };
                                if md.file_type().is_symlink() {
                                    continue;
                                }
                                had_child = true;
                                let child_rel = dir_rel.join(entry.file_name());
                                if md.is_dir() {
                                    local_stack.push((child_fs, child_rel));
                                } else if md.is_file() {
                                    let len = md.len();
                                    let rel = path_to_tar_slash_string(&child_rel);
                                    local_bytes += len;
                                    local_files.push(ManifestFile {
                                        rel_path: rel.clone(),
                                        size: len,
                                        mtime_secs: metadata_mtime_secs(&md),
                                    });
                                    local_paths.push((rel, child_fs));
                                }
                            }
                            if !had_child {
                                local_paths.push((
                                    format!("{}/", path_to_tar_slash_string(&dir_rel)),
                                    dir_fs,
                                ));
                            }
                        }
                    }

                    if let Ok(mut guard) = results.lock() {
                        guard.push((local_files, local_paths, local_bytes));
                    }
                });
            }
        });

        if let Some(err) = first_err.into_inner().unwrap_or(None) {
            return Err(err);
        }
        if transfer.map(|t| t.is_cancelled()).unwrap_or(false) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Transfer cancelled",
            ));
        }

        for (lf, lp, lb) in results.into_inner().unwrap_or_default() {
            files.extend(lf);
            for (rel, fs_p) in lp {
                path_map.insert(rel, fs_p);
            }
            total_bytes += lb;
        }
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok((files, path_map, total_bytes))
}

/// Compare an incoming manifest against `dest_root` on disk, returning only files that are
/// missing, changed, or newer (incomplete `.wiredrop.part` files are never counted).
pub fn check_manifest_against_dest_sync(
    dest_root: &Path,
    files: &[ManifestFile],
    conflict_mode: ConflictMode,
) -> io::Result<ManifestResponse> {
    let mut needed_files = Vec::new();
    let mut already_present_files = 0u64;
    let mut already_present_bytes = 0u64;

    for mf in files {
        let rel = sanitize_relative_path(&mf.rel_path)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let skip = match conflict_mode {
            ConflictMode::Overwrite => false,
            ConflictMode::SkipIdentical => {
                let long_target = to_windows_long_path(&dest_root.join(&rel));
                matches!(fs::metadata(&long_target), Ok(md) if md.is_file() && md.len() == mf.size)
            }
            ConflictMode::SyncNewer => {
                let long_target = to_windows_long_path(&dest_root.join(&rel));
                if let Ok(md) = fs::metadata(&long_target) {
                    if md.is_file() && md.len() == mf.size {
                        let local_mtime = metadata_mtime_secs(&md);
                        mf.mtime_secs > 0 && local_mtime >= mf.mtime_secs
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        };

        if skip {
            already_present_files += 1;
            already_present_bytes += mf.size;
        } else {
            needed_files.push(mf.rel_path.clone());
        }
    }

    Ok(ManifestResponse {
        needed_files,
        already_present_files,
        already_present_bytes,
    })
}

struct CountingReader<'a, R: Read> {
    inner: R,
    transfer: Option<&'a ActiveTransferState>,
    hasher: Option<blake3::Hasher>,
}

impl<'a, R: Read> Read for CountingReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(t) = self.transfer {
            if t.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
            }
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            if let Some(ref mut hasher) = self.hasher {
                hasher.update(&buf[..n]);
            }
            if let Some(t) = self.transfer {
                t.add_bytes(n as u64);
            }
        }
        Ok(n)
    }
}

/// Stream an uncompressed tar archive of `source_root` (wrapped under `archive_root_name`)
/// directly into `writer`.
pub fn write_folder_tar_sync<W: Write>(
    source_root: &Path,
    archive_root_name: &str,
    writer: W,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<()> {
    write_folder_tar_filtered_sync(source_root, archive_root_name, writer, transfer, None)
}

/// Stream an uncompressed tar archive containing only files in `only_files` (if `Some`),
/// while preserving directory entries.
pub fn write_folder_tar_filtered_sync<W: Write>(
    source_root: &Path,
    archive_root_name: &str,
    writer: W,
    transfer: Option<&ActiveTransferState>,
    only_files: Option<&HashSet<String>>,
) -> io::Result<()> {
    let clean_root_name = sanitize_relative_path(archive_root_name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if clean_root_name.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Folder name cannot be empty",
        ));
    }

    let long_source = to_windows_long_path(source_root);
    let root_meta = fs::symlink_metadata(&long_source)?;

    let mut builder = Builder::new(writer);

    if root_meta.is_file() {
        let rel = path_to_tar_slash_string(&clean_root_name);
        let should_send = only_files.map(|s| s.contains(&rel)).unwrap_or(true);
        if should_send {
            if let Some(t) = transfer {
                t.try_set_current_file(&rel);
            }
            let _ = append_single_file(
                &mut builder,
                &long_source,
                &rel,
                Some(&root_meta),
                transfer,
                false,
            )?;
            if let Some(t) = transfer {
                t.inc_files_completed();
            }
        }
        builder.finish()?;
        builder.into_inner()?.flush()?;
        return Ok(());
    }

    let root_rel_slash = path_to_tar_slash_string(&clean_root_name);
    append_dir_entry(&mut builder, &root_rel_slash, Some(&root_meta))?;

    let mut stack = vec![(long_source, clean_root_name)];

    while let Some((dir_fs, dir_rel)) = stack.pop() {
        if let Some(t) = transfer {
            if t.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
            }
        }
        let mut children: Vec<(PathBuf, PathBuf, fs::Metadata)> = Vec::new();
        for entry_res in fs::read_dir(&dir_fs)? {
            let entry = entry_res?;
            let child_fs = to_windows_long_path(&entry.path());
            let md = fs::symlink_metadata(&child_fs)?;
            if md.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let child_rel = dir_rel.join(&name);
            children.push((child_fs, child_rel, md));
        }

        children.sort_by(|a, b| a.1.cmp(&b.1));

        for (child_fs, child_rel, md) in children {
            let tar_name = path_to_tar_slash_string(&child_rel);
            if md.is_dir() {
                append_dir_entry(&mut builder, &tar_name, Some(&md))?;
                stack.push((child_fs, child_rel));
            } else if md.is_file() {
                let should_send = only_files.map(|s| s.contains(&tar_name)).unwrap_or(true);
                if !should_send {
                    continue;
                }
                if let Some(t) = transfer {
                    t.try_set_current_file(&tar_name);
                }
                let _ = append_single_file(
                    &mut builder,
                    &child_fs,
                    &tar_name,
                    Some(&md),
                    transfer,
                    false,
                )?;
                if let Some(t) = transfer {
                    t.inc_files_completed();
                }
            }
        }
    }

    builder.finish()?;
    builder.into_inner()?.flush()?;
    Ok(())
}

struct PrefetchedSmallFile {
    rel_path: String,
    bytes: Vec<u8>,
    mtime_secs: u64,
    blake3_hex: Option<String>,
}

enum PrefetchOutcome {
    Ready(PrefetchedSmallFile),
    SkippedLocked(String),
    Error(io::Error),
}

fn ensure_tar_parent_dirs<W: Write>(
    builder: &mut Builder<W>,
    rel_path: &str,
    emitted_dirs: &mut HashSet<String>,
) -> io::Result<()> {
    let mut pos = 0usize;
    while let Some(idx) = rel_path[pos..].find('/') {
        let slash_idx = pos + idx;
        let dir_rel = &rel_path[..slash_idx];
        if !dir_rel.is_empty() && !emitted_dirs.contains(dir_rel) {
            append_dir_entry(builder, dir_rel, None)?;
            emitted_dirs.insert(dir_rel.to_string());
        }
        pos = slash_idx + 1;
    }
    Ok(())
}

fn stream_manifest_into_builder<W: Write>(
    builder: &mut Builder<W>,
    source_root: &Path,
    archive_root_name: &str,
    manifest: &[ManifestFile],
    path_map: &HashMap<String, PathBuf>,
    only_files: Option<&HashSet<String>>,
    transfer: Option<&ActiveTransferState>,
    verify_blake3: bool,
    skip_locked_files: bool,
) -> io::Result<(Vec<FileChecksum>, Vec<String>)> {
    let clean_root_name = sanitize_relative_path(archive_root_name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let long_source = to_windows_long_path(source_root);
    let root_meta = fs::symlink_metadata(&long_source)?;
    let mut emitted_dirs: HashSet<String> = HashSet::new();

    if root_meta.is_dir() {
        let root_slash = path_to_tar_slash_string(&clean_root_name);
        append_dir_entry(builder, &root_slash, Some(&root_meta))?;
        emitted_dirs.insert(root_slash);

        let mut empty_dirs: Vec<&String> = path_map.keys().filter(|k| k.ends_with('/')).collect();
        empty_dirs.sort();
        for dir_key in empty_dirs {
            let trimmed = dir_key.trim_end_matches('/');
            ensure_tar_parent_dirs(builder, trimmed, &mut emitted_dirs)?;
            if !emitted_dirs.contains(trimmed) {
                append_dir_entry(builder, trimmed, None)?;
                emitted_dirs.insert(trimmed.to_string());
            }
        }
    }

    let mut small_jobs: Vec<(String, PathBuf)> = Vec::new();
    let mut large_jobs: Vec<(String, PathBuf)> = Vec::new();

    for mf in manifest {
        if let Some(only) = only_files {
            if !only.contains(&mf.rel_path) {
                continue;
            }
        }
        let Some(fs_path) = path_map.get(&mf.rel_path) else {
            continue;
        };
        if mf.size <= SMALL_FILE_THRESHOLD as u64 {
            small_jobs.push((mf.rel_path.clone(), fs_path.clone()));
        } else {
            large_jobs.push((mf.rel_path.clone(), fs_path.clone()));
        }
    }

    let mut checksums = Vec::new();
    let mut skipped_locked = Vec::new();

    // 4-thread prefetcher pool (bounded channel of 24 <= ~28 MB RAM) for small files.
    if !small_jobs.is_empty() {
        let total_small = small_jobs.len();
        let queue = Mutex::new(VecDeque::from(small_jobs));
        let (tx, rx) = mpsc::sync_channel::<PrefetchOutcome>(24);
        let worker_count = 4.min(total_small).max(1);
        let abort_flag = AtomicBool::new(false);
        let mut loop_err: Option<io::Error> = None;

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let q_ref = &queue;
                let tx_w = tx.clone();
                let abort_ref = &abort_flag;
                scope.spawn(move || loop {
                    if abort_ref.load(Ordering::Acquire)
                        || transfer.map(|t| t.is_cancelled()).unwrap_or(false)
                    {
                        break;
                    }
                    let job = match q_ref.lock() {
                        Ok(mut g) => g.pop_front(),
                        Err(_) => None,
                    };
                    let Some((rel_path, fs_path)) = job else {
                        break;
                    };
                    let res = (|| -> io::Result<PrefetchedSmallFile> {
                        let mut f = open_file_sequential(&fs_path)?;
                        let md = f.metadata()?;
                        let mut bytes = Vec::with_capacity(
                            md.len().min(SMALL_FILE_THRESHOLD as u64) as usize,
                        );
                        f.read_to_end(&mut bytes)?;
                        let mtime_secs = metadata_mtime_secs(&md);
                        let blake3_hex = if verify_blake3 {
                            Some(blake3::hash(&bytes).to_hex().to_string())
                        } else {
                            None
                        };
                        Ok(PrefetchedSmallFile {
                            rel_path,
                            bytes,
                            mtime_secs,
                            blake3_hex,
                        })
                    })();

                    let msg = match res {
                        Ok(pf) => PrefetchOutcome::Ready(pf),
                        Err(e) if skip_locked_files && is_locked_file_error(&e) => {
                            PrefetchOutcome::SkippedLocked(format!(
                                "Skipped locked file '{}': {e}",
                                fs_path.display()
                            ))
                        }
                        Err(e) => PrefetchOutcome::Error(e),
                    };

                    if tx_w.send(msg).is_err() {
                        break;
                    }
                });
            }
            drop(tx);

            for msg in rx {
                if transfer.map(|t| t.is_cancelled()).unwrap_or(false) {
                    abort_flag.store(true, Ordering::Release);
                    loop_err = Some(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Transfer cancelled",
                    ));
                    break;
                }
                match msg {
                    PrefetchOutcome::Ready(pf) => {
                        if let Err(e) = (|| -> io::Result<()> {
                            ensure_tar_parent_dirs(builder, &pf.rel_path, &mut emitted_dirs)?;
                            if let Some(t) = transfer {
                                t.try_set_current_file(&pf.rel_path);
                            }
                            let mut header = Header::new_gnu();
                            header.set_entry_type(EntryType::Regular);
                            header.set_size(pf.bytes.len() as u64);
                            header.set_mode(0o644);
                            if pf.mtime_secs > 0 {
                                header.set_mtime(pf.mtime_secs);
                            }
                            builder.append_data(&mut header, &pf.rel_path, &pf.bytes[..])?;
                            if let Some(t) = transfer {
                                t.add_bytes(pf.bytes.len() as u64);
                                t.inc_files_completed();
                            }
                            if let Some(hex) = pf.blake3_hex {
                                checksums.push(FileChecksum {
                                    rel_path: pf.rel_path,
                                    blake3_hex: hex,
                                });
                            }
                            Ok(())
                        })() {
                            abort_flag.store(true, Ordering::Release);
                            loop_err = Some(e);
                            break;
                        }
                    }
                    PrefetchOutcome::SkippedLocked(warn) => {
                        skipped_locked.push(warn);
                        if let Some(t) = transfer {
                            t.inc_files_skipped();
                            t.inc_files_completed();
                        }
                    }
                    PrefetchOutcome::Error(e) => {
                        abort_flag.store(true, Ordering::Release);
                        loop_err = Some(e);
                        break;
                    }
                }
            }
        });

        if let Some(err) = loop_err {
            return Err(err);
        }
    }

    // Stream files > 1 MB directly with sequential scan hint and on-the-fly BLAKE3 hashing.
    for (rel_path, fs_path) in large_jobs {
        if transfer.map(|t| t.is_cancelled()).unwrap_or(false) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Transfer cancelled",
            ));
        }
        ensure_tar_parent_dirs(builder, &rel_path, &mut emitted_dirs)?;
        if let Some(t) = transfer {
            t.try_set_current_file(&rel_path);
        }

        match append_single_file(builder, &fs_path, &rel_path, None, transfer, verify_blake3) {
            Ok(opt_hex) => {
                if let Some(hex) = opt_hex {
                    checksums.push(FileChecksum {
                        rel_path,
                        blake3_hex: hex,
                    });
                }
                if let Some(t) = transfer {
                    t.inc_files_completed();
                }
            }
            Err(e) if skip_locked_files && is_locked_file_error(&e) => {
                skipped_locked.push(format!(
                    "Skipped locked file '{}': {e}",
                    fs_path.display()
                ));
                if let Some(t) = transfer {
                    t.inc_files_skipped();
                    t.inc_files_completed();
                }
            }
            Err(e) => return Err(e),
        }
    }

    Ok((checksums, skipped_locked))
}

/// Stream a folder tar directly from a pre-collected manifest + lookup map (zero directory
/// re-walk), with 4-thread small-file prefetching, optional `zstd` level-1 framing,
/// locked-file skipping, and streaming `BLAKE3` hashes.
pub fn write_folder_tar_from_manifest_sync<W: Write>(
    source_root: &Path,
    archive_root_name: &str,
    writer: W,
    manifest: &[ManifestFile],
    path_map: &HashMap<String, PathBuf>,
    only_files: Option<&HashSet<String>>,
    transfer: Option<&ActiveTransferState>,
    use_zstd: bool,
    verify_blake3: bool,
    skip_locked_files: bool,
) -> io::Result<(Vec<FileChecksum>, Vec<String>)> {
    let buf_writer = BufWriter::with_capacity(IO_BUFFER_SIZE, writer);
    if use_zstd {
        let encoder = zstd::stream::write::Encoder::new(buf_writer, 1)?;
        let mut builder = Builder::new(encoder);
        let res = stream_manifest_into_builder(
            &mut builder,
            source_root,
            archive_root_name,
            manifest,
            path_map,
            only_files,
            transfer,
            verify_blake3,
            skip_locked_files,
        )?;
        builder.finish()?;
        let encoder = builder.into_inner()?;
        let mut inner = encoder.finish()?;
        inner.flush()?;
        Ok(res)
    } else {
        let mut builder = Builder::new(buf_writer);
        let res = stream_manifest_into_builder(
            &mut builder,
            source_root,
            archive_root_name,
            manifest,
            path_map,
            only_files,
            transfer,
            verify_blake3,
            skip_locked_files,
        )?;
        builder.finish()?;
        builder.into_inner()?.flush()?;
        Ok(res)
    }
}

fn append_dir_entry<W: Write>(
    builder: &mut Builder<W>,
    tar_name: &str,
    meta: Option<&fs::Metadata>,
) -> io::Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    if let Some(m) = meta {
        let secs = metadata_mtime_secs(m);
        if secs > 0 {
            header.set_mtime(secs);
        }
    }
    let dir_name = if tar_name.ends_with('/') {
        tar_name.to_string()
    } else {
        format!("{tar_name}/")
    };
    builder.append_data(&mut header, &dir_name, io::empty())
}

fn append_single_file<W: Write>(
    builder: &mut Builder<W>,
    fs_path: &Path,
    tar_name: &str,
    meta: Option<&fs::Metadata>,
    transfer: Option<&ActiveTransferState>,
    verify_blake3: bool,
) -> io::Result<Option<String>> {
    let file = open_file_sequential(fs_path)?;
    let actual_meta = file.metadata()?;
    let actual_len = actual_meta.len();
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(actual_len);
    header.set_mode(0o644);
    let mtime_secs = meta
        .map(metadata_mtime_secs)
        .filter(|&s| s > 0)
        .unwrap_or_else(|| metadata_mtime_secs(&actual_meta));
    if mtime_secs > 0 {
        header.set_mtime(mtime_secs);
    }
    let mut reader = CountingReader {
        inner: BufReader::with_capacity(IO_BUFFER_SIZE, file),
        transfer,
        hasher: if verify_blake3 {
            Some(blake3::Hasher::new())
        } else {
            None
        },
    };
    builder.append_data(&mut header, tar_name, &mut reader)?;
    Ok(reader
        .hasher
        .map(|h| h.finalize().to_hex().to_string()))
}

fn ensure_dir_cached(dir: &Path, cache: &mut HashSet<PathBuf>) -> io::Result<()> {
    if cache.contains(dir) {
        return Ok(());
    }
    let long_dir = to_windows_long_path(dir);
    fs::create_dir_all(&long_dir)?;
    cache.insert(dir.to_path_buf());
    Ok(())
}

fn promote_part_file(long_part: &Path, long_target: &Path) -> io::Result<()> {
    if let Ok(existing) = fs::metadata(long_target) {
        let mut perms = existing.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(long_target, perms);
        }
    }
    if fs::rename(long_part, long_target).is_err() {
        let _ = fs::remove_file(long_target);
        fs::rename(long_part, long_target)?;
    }
    Ok(())
}

struct SmallFileWriteJob {
    long_part: PathBuf,
    long_target: PathBuf,
    rel_display: String,
    data: Vec<u8>,
    mtime_secs: u64,
}

fn read_exact_cancellable<R: Read>(
    reader: &mut R,
    mut buf: &mut [u8],
    transfer: Option<&ActiveTransferState>,
) -> io::Result<()> {
    while !buf.is_empty() {
        if let Some(t) = transfer {
            if t.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
            }
        }
        let chunk_len = buf.len().min(64 * 1024);
        match reader.read(&mut buf[..chunk_len]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Unexpected EOF reading tar entry",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Extract an incoming tar stream into `dest_root` atomically via `.wiredrop.part` files,
/// with path traversal protection, Windows long-path support, and `ConflictMode` handling.
pub fn extract_tar_stream_sync<R: Read>(
    reader: R,
    dest_root: &Path,
    conflict_mode: ConflictMode,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<ExtractStats> {
    let (stats, _) = extract_tar_stream_with_options_sync(
        reader,
        dest_root,
        conflict_mode,
        transfer,
        false,
        false,
    )?;
    Ok(stats)
}

/// Extract an incoming (optionally `zstd`-compressed) tar stream into `dest_root` using a
/// 4-thread writer pool for files `<= 1 MB`, pre-allocation for larger files, `mtime`
/// preservation, atomic `.wiredrop.part` writes, and optional `BLAKE3` verification.
pub fn extract_tar_stream_with_options_sync<R: Read>(
    reader: R,
    dest_root: &Path,
    conflict_mode: ConflictMode,
    transfer: Option<&ActiveTransferState>,
    use_zstd: bool,
    verify_blake3: bool,
) -> io::Result<(ExtractStats, Vec<FileChecksum>)> {
    if use_zstd {
        let decoder = zstd::stream::read::Decoder::new(reader)?;
        let mut archive = Archive::new(decoder);
        extract_tar_archive_inner(
            &mut archive,
            dest_root,
            conflict_mode,
            transfer,
            verify_blake3,
        )
    } else {
        let mut archive = Archive::new(reader);
        extract_tar_archive_inner(
            &mut archive,
            dest_root,
            conflict_mode,
            transfer,
            verify_blake3,
        )
    }
}

fn extract_tar_archive_inner<R: Read>(
    archive: &mut Archive<R>,
    dest_root: &Path,
    conflict_mode: ConflictMode,
    transfer: Option<&ActiveTransferState>,
    verify_blake3: bool,
) -> io::Result<(ExtractStats, Vec<FileChecksum>)> {
    let long_root = to_windows_long_path(dest_root);
    fs::create_dir_all(&long_root)?;

    let mut created_dirs: HashSet<PathBuf> = HashSet::with_capacity(256);
    created_dirs.insert(dest_root.to_path_buf());

    let mut scratch = vec![0u8; IO_BUFFER_SIZE];
    let files_written = AtomicU64::new(0);
    let bytes_written = AtomicU64::new(0);
    let mut files_skipped = 0u64;
    let mut large_checksums: Vec<FileChecksum> = Vec::new();
    let fatal_flag = AtomicBool::new(false);
    let first_worker_err: Mutex<Option<io::Error>> = Mutex::new(None);
    let worker_checksums: Mutex<Vec<FileChecksum>> = Mutex::new(Vec::new());

    let (tx, rx) = mpsc::sync_channel::<SmallFileWriteJob>(24);
    let shared_rx = Arc::new(Mutex::new(rx));
    let mut read_err: Option<io::Error> = None;

    std::thread::scope(|scope| {
        for _ in 0..4 {
            let rx_ref = Arc::clone(&shared_rx);
            let fw_ref = &files_written;
            let bw_ref = &bytes_written;
            let fatal_ref = &fatal_flag;
            let err_ref = &first_worker_err;
            let cs_ref = &worker_checksums;

            scope.spawn(move || {
                let mut local_cs = Vec::new();
                loop {
                    if fatal_ref.load(Ordering::Acquire) {
                        break;
                    }
                    let job = match rx_ref.lock() {
                        Ok(guard) => match guard.recv() {
                            Ok(j) => j,
                            Err(_) => break,
                        },
                        Err(_) => break,
                    };

                    if fatal_ref.load(Ordering::Acquire)
                        || transfer.map(|t| t.is_cancelled()).unwrap_or(false)
                    {
                        let _ = fs::remove_file(&job.long_part);
                        fatal_ref.store(true, Ordering::Release);
                        break;
                    }

                    let write_res = (|| -> io::Result<()> {
                        let mut out_file = OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(true)
                            .open(&job.long_part)?;
                        out_file.write_all(&job.data)?;
                        apply_file_mtime(&out_file, job.mtime_secs);
                        out_file.flush()?;
                        drop(out_file);
                        promote_part_file(&job.long_part, &job.long_target)?;
                        Ok(())
                    })();

                    match write_res {
                        Ok(()) => {
                            let len = job.data.len() as u64;
                            if verify_blake3 {
                                local_cs.push(FileChecksum {
                                    rel_path: job.rel_display,
                                    blake3_hex: blake3::hash(&job.data).to_hex().to_string(),
                                });
                            }
                            fw_ref.fetch_add(1, Ordering::Relaxed);
                            bw_ref.fetch_add(len, Ordering::Relaxed);
                            if let Some(t) = transfer {
                                t.add_bytes(len);
                                t.inc_files_completed();
                            }
                        }
                        Err(e) => {
                            let _ = fs::remove_file(&job.long_part);
                            fatal_ref.store(true, Ordering::Release);
                            if let Ok(mut guard) = err_ref.lock() {
                                if guard.is_none() {
                                    *guard = Some(e);
                                }
                            }
                            break;
                        }
                    }
                }

                if verify_blake3 && !local_cs.is_empty() {
                    if let Ok(mut guard) = cs_ref.lock() {
                        guard.extend(local_cs);
                    }
                }
            });
        }

        let entries_res = archive.entries();
        let entries = match entries_res {
            Ok(e) => e,
            Err(e) => {
                drop(tx);
                read_err = Some(e);
                return;
            }
        };

        for entry_res in entries {
            if fatal_flag.load(Ordering::Acquire)
                || transfer.map(|t| t.is_cancelled()).unwrap_or(false)
            {
                fatal_flag.store(true, Ordering::Release);
                read_err = Some(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
                break;
            }
            let mut entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(e);
                    break;
                }
            };
            let raw_bytes = entry.path_bytes();
            let raw_str = match String::from_utf8(raw_bytes.to_vec()) {
                Ok(s) => s,
                Err(_) => {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Tar entry path is not valid UTF-8",
                    ));
                    break;
                }
            };

            let rel_path = match sanitize_relative_path(&raw_str) {
                Ok(p) => p,
                Err(e) => {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(io::Error::new(io::ErrorKind::InvalidData, e));
                    break;
                }
            };

            if rel_path.as_os_str().is_empty() {
                continue;
            }

            let target_path = dest_root.join(&rel_path);
            let entry_type = entry.header().entry_type();

            if entry_type.is_dir() {
                if let Err(e) = ensure_dir_cached(&target_path, &mut created_dirs) {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(e);
                    break;
                }
                continue;
            }

            if !(entry_type.is_file() || entry_type == EntryType::Continuous) {
                continue;
            }

            if let Some(parent) = target_path.parent() {
                if let Err(e) = ensure_dir_cached(parent, &mut created_dirs) {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(e);
                    break;
                }
            }

            let rel_display = path_to_tar_slash_string(&rel_path);
            if let Some(t) = transfer {
                t.try_set_current_file(&rel_display);
            }

            let entry_size = match entry.header().size() {
                Ok(sz) => sz,
                Err(e) => {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(e);
                    break;
                }
            };
            let mtime_secs = entry.header().mtime().unwrap_or(0);
            let long_target = to_windows_long_path(&target_path);

            let skip_existing = match conflict_mode {
                ConflictMode::Overwrite => false,
                ConflictMode::SkipIdentical => {
                    matches!(fs::metadata(&long_target), Ok(ex) if ex.is_file() && ex.len() == entry_size)
                }
                ConflictMode::SyncNewer => {
                    if let Ok(ex) = fs::metadata(&long_target) {
                        ex.is_file()
                            && ex.len() == entry_size
                            && mtime_secs > 0
                            && metadata_mtime_secs(&ex) >= mtime_secs
                    } else {
                        false
                    }
                }
            };

            if skip_existing {
                files_skipped += 1;
                if let Some(t) = transfer {
                    t.add_bytes(entry_size);
                    t.inc_files_skipped();
                    t.inc_files_completed();
                }
                continue;
            }

            let part_path = part_path_for(&target_path);
            let long_part = to_windows_long_path(&part_path);

            if entry_size <= SMALL_FILE_THRESHOLD as u64 {
                let mut data = vec![0u8; entry_size as usize];
                if let Err(e) = read_exact_cancellable(&mut entry, &mut data, transfer) {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(e);
                    break;
                }
                let job = SmallFileWriteJob {
                    long_part,
                    long_target,
                    rel_display,
                    data,
                    mtime_secs,
                };
                if tx.send(job).is_err() {
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Extraction worker pool terminated unexpectedly",
                    ));
                    break;
                }
            } else {
                let mut out_file = match OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&long_part)
                {
                    Ok(f) => f,
                    Err(e) => {
                        fatal_flag.store(true, Ordering::Release);
                        read_err = Some(e);
                        break;
                    }
                };
                let _ = out_file.set_len(entry_size);

                let mut entry_bytes_written = 0u64;
                let mut hasher = if verify_blake3 {
                    Some(blake3::Hasher::new())
                } else {
                    None
                };

                loop {
                    if fatal_flag.load(Ordering::Acquire)
                        || transfer.map(|t| t.is_cancelled()).unwrap_or(false)
                    {
                        fatal_flag.store(true, Ordering::Release);
                        read_err = Some(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "Transfer cancelled",
                        ));
                        break;
                    }
                    let n = match entry.read(&mut scratch) {
                        Ok(n) => n,
                        Err(e) => {
                            fatal_flag.store(true, Ordering::Release);
                            read_err = Some(e);
                            break;
                        }
                    };
                    if n == 0 {
                        break;
                    }
                    if let Err(e) = out_file.write_all(&scratch[..n]) {
                        fatal_flag.store(true, Ordering::Release);
                        read_err = Some(e);
                        break;
                    }
                    if let Some(ref mut h) = hasher {
                        h.update(&scratch[..n]);
                    }
                    entry_bytes_written += n as u64;
                    bytes_written.fetch_add(n as u64, Ordering::Relaxed);
                    if let Some(t) = transfer {
                        t.add_bytes(n as u64);
                    }
                }

                if read_err.is_some() {
                    drop(out_file);
                    let _ = fs::remove_file(&long_part);
                    break;
                }

                apply_file_mtime(&out_file, mtime_secs);
                if let Err(e) = out_file.flush() {
                    drop(out_file);
                    let _ = fs::remove_file(&long_part);
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(e);
                    break;
                }
                drop(out_file);

                if entry_bytes_written != entry_size {
                    let _ = fs::remove_file(&long_part);
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "Incomplete file '{}': wrote {entry_bytes_written} of {entry_size} bytes",
                            rel_display
                        ),
                    ));
                    break;
                }

                if let Err(e) = promote_part_file(&long_part, &long_target) {
                    let _ = fs::remove_file(&long_part);
                    fatal_flag.store(true, Ordering::Release);
                    read_err = Some(e);
                    break;
                }

                if let Some(h) = hasher {
                    large_checksums.push(FileChecksum {
                        rel_path: rel_display,
                        blake3_hex: h.finalize().to_hex().to_string(),
                    });
                }

                files_written.fetch_add(1, Ordering::Relaxed);
                if let Some(t) = transfer {
                    t.inc_files_completed();
                }
            }
        }

        drop(tx);
    });

    if let Some(err) = first_worker_err.into_inner().unwrap_or(None) {
        return Err(err);
    }
    if let Some(err) = read_err {
        return Err(err);
    }
    if transfer.map(|t| t.is_cancelled()).unwrap_or(false) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Transfer cancelled",
        ));
    }

    let mut all_checksums = worker_checksums.into_inner().unwrap_or_default();
    all_checksums.extend(large_checksums);

    Ok((
        ExtractStats {
            files_written: files_written.load(Ordering::Relaxed),
            files_skipped,
            bytes_written: bytes_written.load(Ordering::Relaxed),
        },
        all_checksums,
    ))
}

async fn io_cancellable<T, F>(
    fut: F,
    mut cancel_rx: Option<&mut watch::Receiver<bool>>,
    timeout_secs: u64,
    op_name: &str,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    tokio::pin!(fut);
    let sleep = tokio::time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(sleep);

    loop {
        match cancel_rx.as_mut() {
            Some(rx) => {
                if *rx.borrow() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Transfer cancelled",
                    ));
                }
                tokio::select! {
                    res = &mut fut => return res,
                    _ = &mut sleep => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("{op_name} stalled for {timeout_secs}s (network timeout)"),
                        ));
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "Transfer cancelled",
                            ));
                        }
                    }
                }
            }
            None => {
                tokio::select! {
                    res = &mut fut => return res,
                    _ = &mut sleep => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("{op_name} stalled for {timeout_secs}s (network timeout)"),
                        ));
                    }
                }
            }
        }
    }
}

pub async fn write_json_frame<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    value: &T,
    max_len: usize,
) -> io::Result<()> {
    write_json_frame_cancellable(writer, value, None, max_len).await
}

pub async fn write_json_frame_cancellable<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    value: &T,
    cancel_rx: Option<&mut watch::Receiver<bool>>,
    max_len: usize,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_raw_frame_cancellable(writer, &bytes, cancel_rx, max_len).await
}

async fn write_raw_frame_cancellable<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    cancel_rx: Option<&mut watch::Receiver<bool>>,
    max_len: usize,
) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Frame length {} out of bounds (max {})", bytes.len(), max_len),
        ));
    }
    let len = bytes.len() as u32;
    io_cancellable(
        async {
            writer.write_all(&len.to_be_bytes()).await?;
            writer.write_all(bytes).await?;
            writer.flush().await
        },
        cancel_rx,
        IDLE_IO_TIMEOUT_SECS.max(60),
        "Control frame write",
    )
    .await
}

async fn write_manifest_frame_cancellable<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    value: &T,
    compressed: bool,
    cancel_rx: Option<&mut watch::Receiver<bool>>,
) -> io::Result<()> {
    let json_bytes = serde_json::to_vec(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let payload = if compressed {
        zstd::bulk::compress(&json_bytes, 1)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("zstd manifest compress failed: {e}")))?
    } else {
        json_bytes
    };
    write_raw_frame_cancellable(writer, &payload, cancel_rx, MAX_MANIFEST_BYTES).await
}

pub async fn read_json_frame<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<T> {
    read_json_frame_cancellable(reader, None, max_len, IDLE_IO_TIMEOUT_SECS).await
}

pub async fn read_json_frame_cancellable<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    mut cancel_rx: Option<&mut watch::Receiver<bool>>,
    max_len: usize,
    timeout_secs: u64,
) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    io_cancellable(
        async {
            reader.read_exact(&mut len_buf).await?;
            Ok(())
        },
        cancel_rx.as_deref_mut(),
        timeout_secs,
        "Control frame header read",
    )
    .await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid frame length: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    io_cancellable(
        async {
            reader.read_exact(&mut payload).await?;
            Ok(())
        },
        cancel_rx,
        timeout_secs,
        "Control frame payload read",
    )
    .await?;
    serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid JSON frame: {e}")))
}

async fn read_manifest_frame_cancellable<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    compressed: bool,
    mut cancel_rx: Option<&mut watch::Receiver<bool>>,
) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    io_cancellable(
        async {
            reader.read_exact(&mut len_buf).await?;
            Ok(())
        },
        cancel_rx.as_deref_mut(),
        120,
        "Manifest header read",
    )
    .await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid manifest frame length: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    io_cancellable(
        async {
            reader.read_exact(&mut payload).await?;
            Ok(())
        },
        cancel_rx,
        120,
        "Manifest payload read",
    )
    .await?;

    let json_bytes = if compressed {
        let mut decoder = zstd::stream::read::Decoder::new(&payload[..])?;
        let mut out = Vec::new();
        let mut limited = (&mut decoder).take((MAX_MANIFEST_BYTES + 1) as u64);
        limited.read_to_end(&mut out)?;
        if out.len() > MAX_MANIFEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Decompressed manifest exceeds safety limit",
            ));
        }
        out
    } else {
        payload
    };

    serde_json::from_slice(&json_bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid manifest JSON: {e}"),
        )
    })
}

async fn read_optional_json_frame<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
) -> io::Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid JSON frame length: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    io_cancellable(
        async {
            reader.read_exact(&mut payload).await?;
            Ok(())
        },
        None,
        IDLE_IO_TIMEOUT_SECS,
        "Handshake read",
    )
    .await?;
    let val = serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid JSON frame: {e}")))?;
    Ok(Some(val))
}

pub async fn write_session_end<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    io_cancellable(
        async {
            writer.write_all(&0u32.to_be_bytes()).await?;
            writer.flush().await
        },
        None,
        IDLE_IO_TIMEOUT_SECS,
        "Session end write",
    )
    .await
}

/// Write chunked tar frames from `duplex_rx` using a single reusable 1 MB frame buffer (zero extra
/// `BufWriter` copy) and live optional bandwidth throttling.
pub async fn write_chunked_tar_from_duplex<W: AsyncWrite + Unpin>(
    duplex_rx: &mut tokio::io::DuplexStream,
    writer: &mut W,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<()> {
    write_chunked_tar_from_duplex_throttled(duplex_rx, writer, transfer, None).await
}

pub async fn write_chunked_tar_from_duplex_throttled<W: AsyncWrite + Unpin>(
    duplex_rx: &mut tokio::io::DuplexStream,
    writer: &mut W,
    transfer: Option<&ActiveTransferState>,
    state: Option<&AppState>,
) -> io::Result<()> {
    let mut cancel_rx = transfer.map(|t| t.subscribe_cancel());
    let mut frame = vec![0u8; 4 + TAR_CHUNK_SIZE];
    let mut bucket_tokens: f64 = 0.0;
    let mut last_refill = Instant::now();

    loop {
        if let Some(t) = transfer {
            if t.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
            }
        }
        let n = io_cancellable(
            duplex_rx.read(&mut frame[4..]),
            cancel_rx.as_mut(),
            IDLE_IO_TIMEOUT_SECS,
            "Tar producer read",
        )
        .await?;
        if n == 0 {
            break;
        }

        // Dynamic live token-bucket throttling if bandwidth_limit_mbps > 0.
        if let Some(st) = state {
            let limit_mbps = st.bandwidth_limit_mbps.load(Ordering::Relaxed);
            if limit_mbps > 0 {
                let rate_bps = (limit_mbps as f64) * 1_048_576.0;
                let now = Instant::now();
                let elapsed = now.duration_since(last_refill).as_secs_f64();
                last_refill = now;
                bucket_tokens = (bucket_tokens + elapsed * rate_bps).min(rate_bps * 1.5);
                bucket_tokens -= n as f64;
                if bucket_tokens < 0.0 {
                    let wait_secs = (-bucket_tokens / rate_bps).min(5.0);
                    if wait_secs > 0.001 {
                        let sleep = tokio::time::sleep(Duration::from_secs_f64(wait_secs));
                        if let Some(rx) = cancel_rx.as_mut() {
                            tokio::select! {
                                _ = sleep => {}
                                _ = rx.changed() => {
                                    if *rx.borrow() {
                                        return Err(io::Error::new(
                                            io::ErrorKind::Interrupted,
                                            "Transfer cancelled",
                                        ));
                                    }
                                }
                            }
                        } else {
                            sleep.await;
                        }
                    }
                }
            }
        }

        frame[..4].copy_from_slice(&(n as u32).to_be_bytes());
        io_cancellable(
            writer.write_all(&frame[..4 + n]),
            cancel_rx.as_mut(),
            IDLE_IO_TIMEOUT_SECS,
            "TCP chunk write",
        )
        .await?;
    }

    io_cancellable(
        async {
            writer.write_all(&0u32.to_be_bytes()).await?;
            writer.flush().await
        },
        cancel_rx.as_mut(),
        IDLE_IO_TIMEOUT_SECS,
        "TCP EOF flush",
    )
    .await?;
    Ok(())
}

async fn read_chunked_tar_to_duplex<R: AsyncRead + Unpin>(
    reader: &mut R,
    duplex_tx: &mut tokio::io::DuplexStream,
    transfer: &ActiveTransferState,
) -> io::Result<()> {
    let mut cancel_rx = transfer.subscribe_cancel();
    let mut buf = vec![0u8; TAR_CHUNK_SIZE];
    loop {
        if transfer.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Transfer cancelled",
            ));
        }
        let mut len_buf = [0u8; 4];
        io_cancellable(
            async {
                reader.read_exact(&mut len_buf).await?;
                Ok(())
            },
            Some(&mut cancel_rx),
            IDLE_IO_TIMEOUT_SECS,
            "TCP chunk header read",
        )
        .await?;

        let mut remaining = u32::from_be_bytes(len_buf) as usize;
        if remaining == 0 {
            break;
        }
        if remaining > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Tar chunk frame too large: {remaining}"),
            ));
        }
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let n = io_cancellable(
                reader.read(&mut buf[..to_read]),
                Some(&mut cancel_rx),
                IDLE_IO_TIMEOUT_SECS,
                "TCP chunk payload read",
            )
            .await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Unexpected EOF inside tar chunk",
                ));
            }
            io_cancellable(
                duplex_tx.write_all(&buf[..n]),
                Some(&mut cancel_rx),
                IDLE_IO_TIMEOUT_SECS,
                "Duplex extract pipe write",
            )
            .await?;
            remaining -= n;
        }
    }
    duplex_tx.shutdown().await?;
    Ok(())
}

async fn connect_mode_b(peer_addr: SocketAddr) -> Result<TcpStream, String> {
    let stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(peer_addr))
        .await
        .map_err(|_| {
            format!(
                "Could not reach peer on port {} — click Fix Firewall on the receiving PC",
                peer_addr.port()
            )
        })?
        .map_err(|e| {
            format!(
                "Could not connect to peer ({}): {e} — ensure WireDrop is open and port {} is allowed",
                peer_addr, peer_addr.port()
            )
        })?;
    configure_tcp_keepalive(&stream);
    Ok(stream)
}

/// Send an instant text/URL clipboard drop over a dedicated short-lived Mode B TCP connection.
pub async fn send_text_to_peer(
    state: Option<&Arc<AppState>>,
    peer_addr: SocketAddr,
    sender_hostname: String,
    text: String,
    pin: Option<String>,
) -> Result<(), String> {
    if text.is_empty() {
        return Err("Message cannot be empty".to_string());
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(format!(
            "Message too large ({} bytes, max {} bytes)",
            text.len(),
            MAX_TEXT_BYTES
        ));
    }

    let mut stream = connect_mode_b(peer_addr).await?;
    let preview: String = text.chars().take(140).collect();

    let header = TransferHeader {
        transfer_id: generate_id("txt"),
        sender_hostname,
        folder_name: "Text Message".to_string(),
        total_bytes: text.len() as u64,
        total_files: 1,
        conflict_mode: ConflictMode::Overwrite,
        has_manifest: false,
        resume_token: None,
        manifest_compressed: false,
        payload_kind: PayloadKind::Text,
        text_preview: Some(preview),
        pin,
        use_zstd: false,
        verify_blake3: false,
        preflight_only: false,
    };

    write_json_frame(&mut stream, &header, MAX_HEADER_BYTES)
        .await
        .map_err(|e| format!("Failed sending text header: {e}"))?;

    let decision: TransferDecision = read_json_frame(&mut stream, MAX_HEADER_BYTES)
        .await
        .map_err(|e| format!("Failed waiting for peer response: {e}"))?;

    if !decision.accepted {
        if decision.pin_required {
            return Err("PIN_REQUIRED: Receiving PC requires a matching transfer PIN".to_string());
        }
        return Err(decision
            .reason
            .unwrap_or_else(|| "Text transfer declined by receiver".to_string()));
    }

    let payload = TextPayload { content: text };
    write_json_frame(&mut stream, &payload, MAX_TEXT_BYTES + 4096)
        .await
        .map_err(|e| format!("Failed sending text payload: {e}"))?;

    let result: TransferResult = read_json_frame(&mut stream, MAX_HEADER_BYTES)
        .await
        .map_err(|e| format!("Failed reading peer confirmation: {e}"))?;

    let _ = write_session_end(&mut stream).await;

    if let Some(st) = state {
        st.log_diag(format!("Sent text drop to {peer_addr}")).await;
    }

    if result.ok {
        Ok(())
    } else {
        Err(result
            .error
            .unwrap_or_else(|| "Peer rejected text drop".to_string()))
    }
}

/// Pre-flight manifest exchange for drag-and-drop web uploads: checks conflict mode/manifest
/// with receiver and receives a cached `resume_token` so duplicate uploads aren't double-prompted.
pub async fn preflight_folder_with_peer(
    state: &Arc<AppState>,
    peer_addr: SocketAddr,
    folder_name: &str,
    manifest: Vec<ManifestFile>,
    total_bytes: u64,
    conflict_mode: ConflictMode,
    pin: Option<String>,
) -> Result<(String, ManifestResponse), String> {
    let mut stream = connect_mode_b(peer_addr).await?;
    let resume_token = generate_id("pre");
    let manifest_compressed = manifest.len() >= 128;

    let header = TransferHeader {
        transfer_id: generate_id("pretx"),
        sender_hostname: state.hostname.clone(),
        folder_name: folder_name.to_string(),
        total_bytes,
        total_files: manifest.len() as u64,
        conflict_mode,
        has_manifest: true,
        resume_token: Some(resume_token.clone()),
        manifest_compressed,
        payload_kind: PayloadKind::Folder,
        text_preview: None,
        pin,
        use_zstd: false,
        verify_blake3: false,
        preflight_only: true,
    };

    write_json_frame(&mut stream, &header, MAX_HEADER_BYTES)
        .await
        .map_err(|e| format!("Failed sending preflight header: {e}"))?;

    let decision: TransferDecision = read_json_frame_cancellable(
        &mut stream,
        None,
        MAX_HEADER_BYTES,
        300,
    )
    .await
    .map_err(|e| format!("Failed waiting for peer acceptance: {e}"))?;

    if !decision.accepted {
        if decision.pin_required {
            return Err("PIN_REQUIRED: Receiving PC requires a valid PIN".to_string());
        }
        return Err(decision
            .reason
            .unwrap_or_else(|| "Transfer declined by receiver".to_string()));
    }

    write_manifest_frame_cancellable(&mut stream, &manifest, manifest_compressed, None)
        .await
        .map_err(|e| format!("Failed sending preflight manifest: {e}"))?;

    let resp: ManifestResponse =
        read_manifest_frame_cancellable(&mut stream, manifest_compressed, None)
            .await
            .map_err(|e| format!("Failed reading preflight response: {e}"))?;

    let _ = write_session_end(&mut stream).await;
    Ok((resume_token, resp))
}

/// Send a single folder over a new TCP connection (closes session cleanly after completion).
pub async fn send_folder_to_peer(
    state: Arc<AppState>,
    peer_addr: SocketAddr,
    peer_label: String,
    folder_path: PathBuf,
    conflict_mode: ConflictMode,
) -> Result<TransferResult, String> {
    let _awake = KeepAwakeGuard::acquire();
    let mut stream = connect_mode_b(peer_addr).await?;

    let res = send_one_folder_on_stream(
        &state,
        &mut stream,
        peer_label,
        &folder_path,
        conflict_mode,
        None,
        None,
    )
    .await;

    let _ = write_session_end(&mut stream).await;
    res
}

/// Send one folder on an already-open persistent TCP connection.
pub async fn send_one_folder_on_stream(
    state: &Arc<AppState>,
    stream: &mut TcpStream,
    peer_label: String,
    folder_path: &Path,
    conflict_mode: ConflictMode,
    precomputed_stats: Option<(String, u64, u64)>,
    resume_token: Option<String>,
) -> Result<TransferResult, String> {
    let transfer_id = generate_id("tx");
    let ignore_junk = state.ignore_os_junk.load(Ordering::Relaxed);
    let (folder_name, known_bytes, known_files) = match precomputed_stats {
        Some(stats) => stats,
        None => {
            let name = folder_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Folder".to_string());
            let p = folder_path.to_path_buf();
            let stats = tokio::task::spawn_blocking(move || {
                scan_folder_cancellable_sync(&p, ignore_junk, None)
            })
            .await
            .map_err(|e| format!("Folder scan panicked: {e}"))?
            .map_err(|e| format!("Failed scanning source folder: {e}"))?;
            (name, stats.total_bytes, stats.total_files)
        }
    };

    let use_zstd = state.enable_zstd.load(Ordering::Relaxed);
    let verify_blake3 = state.verify_blake3.load(Ordering::Relaxed);

    let mut tx_state = ActiveTransferState::new(
        transfer_id.clone(),
        TransferDirection::Send,
        TransferPhase::Scanning,
        peer_label,
        folder_name.clone(),
        known_bytes,
        known_files,
    );
    tx_state.folder_path = Some(folder_path.to_string_lossy().into_owned());
    tx_state.conflict_mode = conflict_mode;
    tx_state.use_zstd = use_zstd;
    tx_state.verify_blake3 = verify_blake3;

    let transfer = state.register_active_transfer(Arc::new(tx_state)).await;

    let res = send_one_folder_on_existing_state(
        state,
        &transfer,
        stream,
        folder_path,
        &folder_name,
        conflict_mode,
        resume_token,
        None,
        use_zstd,
        verify_blake3,
    )
    .await;

    match &res {
        Ok(r) if r.ok => {
            transfer.blake3_verified.store(r.blake3_verified, Ordering::Release);
            transfer.set_phase(TransferPhase::Completed).await;
        }
        Ok(r) => {
            let msg = r
                .error
                .clone()
                .unwrap_or_else(|| "Peer reported failure".to_string());
            transfer.set_error(msg).await;
        }
        Err(e) => {
            if e.contains("Declined") {
                transfer.set_phase(TransferPhase::Declined).await;
            } else {
                transfer.set_error(e.clone()).await;
            }
        }
    }

    state.finish_active_transfer(&transfer_id).await;
    res
}

pub async fn send_one_folder_on_existing_state(
    state: &Arc<AppState>,
    transfer: &Arc<ActiveTransferState>,
    stream: &mut TcpStream,
    folder_path: &Path,
    folder_name: &str,
    conflict_mode: ConflictMode,
    resume_token: Option<String>,
    pin: Option<String>,
    use_zstd: bool,
    verify_blake3: bool,
) -> Result<TransferResult, String> {
    if transfer.is_cancelled() {
        return Err("Transfer cancelled".to_string());
    }

    transfer.reset_progress_for_attempt().await;
    transfer.set_phase(TransferPhase::Scanning).await;

    let ignore_junk = state.ignore_os_junk.load(Ordering::Relaxed);
    let skip_locked_files = state.skip_locked_files.load(Ordering::Relaxed);

    let scan_path = folder_path.to_path_buf();
    let scan_name = folder_name.to_string();
    let transfer_scan = Arc::clone(transfer);

    let (manifest, path_map, total_bytes) = tokio::task::spawn_blocking(move || {
        collect_manifest_sync(&scan_path, &scan_name, ignore_junk, Some(&transfer_scan))
    })
    .await
    .map_err(|e| format!("Manifest scan panicked: {e}"))?
    .map_err(|e| {
        if transfer.is_cancelled() {
            "Transfer cancelled".to_string()
        } else {
            format!("Failed scanning source folder: {e}")
        }
    })?;

    let total_files = manifest.len() as u64;
    transfer.total_bytes.store(total_bytes, Ordering::Relaxed);
    transfer.total_files.store(total_files, Ordering::Relaxed);
    transfer.set_phase(TransferPhase::WaitingAccept).await;

    let has_manifest = matches!(
        conflict_mode,
        ConflictMode::SkipIdentical | ConflictMode::SyncNewer
    );
    let manifest_compressed = has_manifest && manifest.len() >= 128;

    let header = TransferHeader {
        transfer_id: transfer.transfer_id.clone(),
        sender_hostname: state.hostname.clone(),
        folder_name: folder_name.to_string(),
        total_bytes,
        total_files,
        conflict_mode,
        has_manifest,
        resume_token,
        manifest_compressed,
        payload_kind: PayloadKind::Folder,
        text_preview: None,
        pin,
        use_zstd,
        verify_blake3,
        preflight_only: false,
    };

    let mut cancel_rx = transfer.subscribe_cancel();

    write_json_frame_cancellable(stream, &header, Some(&mut cancel_rx), MAX_HEADER_BYTES)
        .await
        .map_err(|e| format!("Failed sending transfer header: {e}"))?;

    let decision: TransferDecision = read_json_frame_cancellable(
        stream,
        Some(&mut cancel_rx),
        MAX_HEADER_BYTES,
        300,
    )
    .await
    .map_err(|e| {
        if transfer.is_cancelled() {
            "Transfer cancelled".to_string()
        } else {
            format!("Timed out waiting for peer to accept transfer: {e}")
        }
    })?;

    if !decision.accepted {
        if decision.pin_required {
            return Err("PIN_REQUIRED: Receiving PC requires a valid transfer PIN".to_string());
        }
        return Err(decision
            .reason
            .unwrap_or_else(|| "Declined by receiver".to_string()));
    }

    let mut needed_set: Option<HashSet<String>> = None;

    if has_manifest {
        write_manifest_frame_cancellable(
            stream,
            &manifest,
            manifest_compressed,
            Some(&mut cancel_rx),
        )
        .await
        .map_err(|e| format!("Failed sending resume manifest: {e}"))?;

        let resp: ManifestResponse = read_manifest_frame_cancellable(
            stream,
            manifest_compressed,
            Some(&mut cancel_rx),
        )
        .await
        .map_err(|e| format!("Failed reading resume manifest response: {e}"))?;

        if resp.already_present_files > 0 || resp.already_present_bytes > 0 {
            transfer
                .apply_resume_baseline(resp.already_present_files, resp.already_present_bytes)
                .await;
        }

        // Short-circuit immediately with zero disk I/O when all files are already up to date.
        if resp.needed_files.is_empty() {
            io_cancellable(
                async {
                    stream.write_all(&0u32.to_be_bytes()).await?;
                    stream.flush().await
                },
                Some(&mut cancel_rx),
                IDLE_IO_TIMEOUT_SECS,
                "Empty resume sentinel write",
            )
            .await
            .map_err(|e| format!("TCP write error: {e}"))?;

            if verify_blake3 {
                let empty_cs: Vec<FileChecksum> = Vec::new();
                write_json_frame_cancellable(
                    stream,
                    &empty_cs,
                    Some(&mut cancel_rx),
                    MAX_MANIFEST_BYTES,
                )
                .await
                .map_err(|e| format!("Failed sending empty checksums: {e}"))?;
            }

            let result: TransferResult = read_json_frame_cancellable(
                stream,
                Some(&mut cancel_rx),
                MAX_HEADER_BYTES,
                IDLE_IO_TIMEOUT_SECS.max(60),
            )
            .await
            .map_err(|e| format!("Failed reading peer confirmation: {e}"))?;

            return Ok(result);
        }

        needed_set = Some(resp.needed_files.into_iter().collect());
    }

    transfer.set_phase(TransferPhase::Active).await;

    let (duplex_tx, mut duplex_rx) = tokio::io::duplex(DUPLEX_BUFFER_SIZE);
    let transfer_clone = Arc::clone(transfer);
    let folder_owned = folder_path.to_path_buf();
    let name_owned = folder_name.to_string();

    let tar_handle = tokio::task::spawn_blocking(move || {
        let sync_bridge = SyncIoBridge::new(duplex_tx);
        write_folder_tar_from_manifest_sync(
            &folder_owned,
            &name_owned,
            sync_bridge,
            &manifest,
            &path_map,
            needed_set.as_ref(),
            Some(&transfer_clone),
            use_zstd,
            verify_blake3,
            skip_locked_files,
        )
    });

    let write_res = write_chunked_tar_from_duplex_throttled(
        &mut duplex_rx,
        stream,
        Some(transfer),
        Some(state),
    )
    .await;

    // CRITICAL: Drop duplex_rx BEFORE awaiting tar_handle so SyncIoBridge unblocks immediately on
    // idle timeout or Cancel instead of deadlocking on a full duplex buffer.
    drop(duplex_rx);

    let tar_res = tar_handle
        .await
        .map_err(|e| format!("Tar builder panicked: {e}"))?;

    write_res.map_err(|e| format!("TCP write error: {e}"))?;
    let (checksums, skipped_locked) =
        tar_res.map_err(|e| format!("Failed building tar stream: {e}"))?;

    if !skipped_locked.is_empty() {
        let mut log_guard = state.skipped_locked_log.lock().await;
        for msg in &skipped_locked {
            if log_guard.len() >= 200 {
                log_guard.remove(0);
            }
            log_guard.push(msg.clone());
        }
        drop(log_guard);
        state
            .log_diag(format!("Skipped {} locked file(s) during send", skipped_locked.len()))
            .await;
    }

    if verify_blake3 {
        write_json_frame_cancellable(
            stream,
            &checksums,
            Some(&mut cancel_rx),
            MAX_MANIFEST_BYTES,
        )
        .await
        .map_err(|e| format!("Failed sending BLAKE3 checksums: {e}"))?;
    }

    let result: TransferResult = read_json_frame_cancellable(
        stream,
        Some(&mut cancel_rx),
        MAX_HEADER_BYTES,
        IDLE_IO_TIMEOUT_SECS.max(60),
    )
    .await
    .map_err(|e| format!("Failed reading peer confirmation: {e}"))?;

    Ok(result)
}

fn is_recoverable_network_error(err: &str) -> bool {
    let lower = err.to_lowercase();
    !(lower.contains("cancelled")
        || lower.contains("declined")
        || lower.contains("pin_required")
        || lower.contains("does not exist")
        || lower.contains("path traversal")
        || lower.contains("cannot be empty")
        || lower.contains("invalid")
        || lower.contains("blake3"))
}

/// Persistent queue worker that sends queued folders sequentially on one persistent TCP
/// connection per peer, supporting Pause/Resume, persistence, and automatic reconnect.
pub async fn run_queue_worker(state: Arc<AppState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut persistent_conn: Option<(SocketAddr, TcpStream)> = None;

    loop {
        if *shutdown_rx.borrow() {
            if let Some((_, mut stream)) = persistent_conn.take() {
                let _ = write_session_end(&mut stream).await;
            }
            break;
        }

        if state.queue_paused.load(Ordering::Acquire) {
            if let Some((_, mut stream)) = persistent_conn.take() {
                let _ = write_session_end(&mut stream).await;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                _ = state.queue_notify.notified() => {}
            }
            continue;
        }

        let next_item: Option<QueuedFolderItem> = {
            let mut q = state.send_queue.lock().await;
            if q.is_empty() {
                None
            } else {
                Some(q.remove(0))
            }
        };

        let Some(item) = next_item else {
            if let Some((_, mut stream)) = persistent_conn.take() {
                let _ = write_session_end(&mut stream).await;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                _ = state.queue_notify.notified() => {}
            }
            continue;
        };

        crate::storage::save_queue(&state).await;

        let Ok(ip) = item.peer_ip.parse() else {
            continue;
        };
        let target_addr = SocketAddr::new(ip, item.peer_port);

        let _awake = KeepAwakeGuard::acquire();
        let transfer_id = generate_id("tx");
        let use_zstd = item.use_zstd || state.enable_zstd.load(Ordering::Relaxed);
        let verify_blake3 = item.verify_blake3 || state.verify_blake3.load(Ordering::Relaxed);

        let mut tx_state = ActiveTransferState::new(
            transfer_id.clone(),
            TransferDirection::Send,
            TransferPhase::Scanning,
            item.peer_label.clone(),
            item.folder_name.clone(),
            item.total_bytes,
            item.total_files,
        );
        tx_state.folder_path = Some(item.folder_path.clone());
        tx_state.peer_ip = Some(item.peer_ip.clone());
        tx_state.peer_port = Some(item.peer_port);
        tx_state.conflict_mode = item.conflict_mode;
        tx_state.use_zstd = use_zstd;
        tx_state.verify_blake3 = verify_blake3;

        let transfer = state.register_active_transfer(Arc::new(tx_state)).await;

        let resume_token = if item.resume_token.is_empty() {
            generate_id("res")
        } else {
            item.resume_token.clone()
        };

        let started_retries_at = Instant::now();
        let mut attempt = 0u32;
        let mut cancel_rx = transfer.subscribe_cancel();
        let mut was_paused = false;

        loop {
            if *shutdown_rx.borrow() || transfer.is_cancelled() {
                if transfer.is_paused() {
                    was_paused = true;
                } else {
                    transfer.set_error("Transfer cancelled".to_string()).await;
                }
                break;
            }

            let mut stream = match persistent_conn.take() {
                Some((addr, s)) if addr == target_addr => s,
                Some((_, mut old_stream)) => {
                    let _ = write_session_end(&mut old_stream).await;
                    match connect_mode_b(target_addr).await {
                        Ok(s) => s,
                        Err(err) => {
                            if !handle_reconnect_wait(
                                &transfer,
                                &err,
                                attempt,
                                started_retries_at,
                                &mut cancel_rx,
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                was_paused = transfer.is_paused();
                                break;
                            }
                            attempt += 1;
                            continue;
                        }
                    }
                }
                None => match connect_mode_b(target_addr).await {
                    Ok(s) => s,
                    Err(err) => {
                        if !handle_reconnect_wait(
                            &transfer,
                            &err,
                            attempt,
                            started_retries_at,
                            &mut cancel_rx,
                            &mut shutdown_rx,
                        )
                        .await
                        {
                            was_paused = transfer.is_paused();
                            break;
                        }
                        attempt += 1;
                        continue;
                    }
                },
            };

            let effective_conflict = if attempt == 0 {
                item.conflict_mode
            } else {
                ConflictMode::SkipIdentical
            };

            let res = send_one_folder_on_existing_state(
                &state,
                &transfer,
                &mut stream,
                Path::new(&item.folder_path),
                &item.folder_name,
                effective_conflict,
                Some(resume_token.clone()),
                item.pin.clone(),
                use_zstd,
                verify_blake3,
            )
            .await;

            match res {
                Ok(result) if result.ok => {
                    transfer
                        .blake3_verified
                        .store(result.blake3_verified, Ordering::Release);
                    transfer.clear_error().await;
                    transfer.set_phase(TransferPhase::Completed).await;
                    persistent_conn = Some((target_addr, stream));
                    break;
                }
                Ok(result) => {
                    let _ = stream.shutdown().await;
                    let msg = result
                        .error
                        .clone()
                        .unwrap_or_else(|| "Peer reported transfer failure".to_string());
                    if is_recoverable_network_error(&msg)
                        && handle_reconnect_wait(
                            &transfer,
                            &msg,
                            attempt,
                            started_retries_at,
                            &mut cancel_rx,
                            &mut shutdown_rx,
                        )
                        .await
                    {
                        attempt += 1;
                        continue;
                    }
                    was_paused = transfer.is_paused();
                    if !was_paused {
                        transfer.set_error(msg).await;
                    }
                    break;
                }
                Err(err) => {
                    let _ = stream.shutdown().await;
                    if transfer.is_paused() {
                        was_paused = true;
                        break;
                    }
                    if err.contains("Declined") {
                        transfer.set_phase(TransferPhase::Declined).await;
                        break;
                    }
                    if is_recoverable_network_error(&err)
                        && !transfer.is_cancelled()
                        && handle_reconnect_wait(
                            &transfer,
                            &err,
                            attempt,
                            started_retries_at,
                            &mut cancel_rx,
                            &mut shutdown_rx,
                        )
                        .await
                    {
                        attempt += 1;
                        continue;
                    }
                    if !transfer.is_paused() {
                        transfer.set_error(err).await;
                    } else {
                        was_paused = true;
                    }
                    break;
                }
            }
        }

        if was_paused {
            if let Some((_, mut s)) = persistent_conn.take() {
                let _ = s.shutdown().await;
            }
            let paused_item = QueuedFolderItem {
                conflict_mode: ConflictMode::SkipIdentical,
                resume_token: resume_token.clone(),
                ..item
            };
            {
                let mut q = state.send_queue.lock().await;
                q.insert(0, paused_item);
            }
            state.queue_paused.store(true, Ordering::Release);
        }

        state.finish_active_transfer(&transfer_id).await;
        crate::storage::save_queue(&state).await;
    }
}

async fn handle_reconnect_wait(
    transfer: &Arc<ActiveTransferState>,
    err: &str,
    attempt: u32,
    started_at: Instant,
    cancel_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if transfer.is_cancelled() || *shutdown_rx.borrow() {
        if !transfer.is_paused() {
            transfer.set_error("Transfer cancelled".to_string()).await;
        }
        return false;
    }
    if started_at.elapsed() >= Duration::from_secs(RECONNECT_MAX_DURATION_SECS) {
        transfer
            .set_error(format!("Connection lost (gave up after 10m): {err}"))
            .await;
        return false;
    }

    transfer
        .set_reconnect_status(format!(
            "Connection interrupted — retrying in {}s (attempt {})...",
            RECONNECT_RETRY_INTERVAL_SECS,
            attempt + 1
        ))
        .await;

    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(RECONNECT_RETRY_INTERVAL_SECS)) => true,
        _ = cancel_rx.changed() => {
            if !transfer.is_paused() {
                transfer.set_error("Transfer cancelled".to_string()).await;
            }
            false
        }
        _ = shutdown_rx.changed() => false,
    }
}

/// Run the Mode B TCP listener on `state.mode_b_port` (convenience wrapper around `run_mode_b_server`).
pub async fn run_mode_b_receiver(
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let port = state.mode_b_port;
    run_mode_b_server(state, port, shutdown_rx).await
}

/// Run the Mode B TCP listener on `tcp_port` accepting persistent peer transfer sessions.
pub async fn run_mode_b_server(
    state: Arc<AppState>,
    tcp_port: u16,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let listener = bind_reusable_tcp_listener(SocketAddr::from(([0, 0, 0, 0], tcp_port)))?;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, peer_addr)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _ = handle_incoming_tcp_connection(st, stream, peer_addr).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("Mode B accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

fn is_apipa_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 169 && v4.octets()[1] == 254)
}

pub async fn handle_incoming_tcp_connection(
    state: Arc<AppState>,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
) -> Result<TransferResult, String> {
    configure_tcp_keepalive(&stream);
    let _awake = KeepAwakeGuard::acquire();

    let mut session_accepted = false;
    let mut last_result: Option<TransferResult> = None;

    while let Some(header) = read_optional_json_frame::<TcpStream, TransferHeader>(&mut stream)
        .await
        .map_err(|e| format!("Failed reading transfer header: {e}"))?
    {
        // Validate optional PIN gate BEFORE auto-accept or modal prompt.
        let expected_pin = state.pin_hash.read().await.clone();
        if let Some(expected_hash) = expected_pin {
            let matches_pin = header
                .pin
                .as_deref()
                .map(|p| crate::storage::hash_pin(p) == expected_hash)
                .unwrap_or(false);
            if !matches_pin {
                let _ = write_json_frame(
                    &mut stream,
                    &TransferDecision {
                        accepted: false,
                        reason: Some("PIN_REQUIRED".to_string()),
                        pin_required: true,
                    },
                    MAX_HEADER_BYTES,
                )
                .await;
                return Err("Rejected incoming transfer due to missing/invalid PIN".to_string());
            }
        }

        let transfer_id = if header.transfer_id.is_empty() {
            generate_id("rx")
        } else {
            header.transfer_id.clone()
        };

        let is_favorite = {
            let favs = state.favorites.read().await;
            favs.iter()
                .any(|f| f.hostname.eq_ignore_ascii_case(&header.sender_hostname))
        };
        let auto_mode = *state.auto_accept_mode.read().await;
        let legacy_auto = state.auto_accept.load(Ordering::Relaxed);

        let auto_accept_policy = match auto_mode {
            AutoAcceptMode::AllWired => is_apipa_ip(peer_addr.ip()) || legacy_auto,
            AutoAcceptMode::FavoritesOnly => is_favorite || legacy_auto,
            AutoAcceptMode::Ask => legacy_auto,
        };

        let preflight_grant = if let Some(ref tok) = header.resume_token {
            let mut grants = state.preflight_grants.lock().await;
            let now = now_unix_ms();
            grants.retain(|_, (exp, _)| *exp > now);
            grants.get(tok).map(|(_, merge)| *merge)
        } else {
            None
        };

        let resume_token_valid = if let Some(ref tok) = header.resume_token {
            let mut tokens = state.accepted_resume_tokens.lock().await;
            let now = now_unix_ms();
            tokens.retain(|_, exp| *exp > now);
            tokens.contains_key(tok)
        } else {
            false
        };

        // Handle TextPayload drops cleanly without spawning file extraction tasks.
        if header.payload_kind == PayloadKind::Text {
            let accepted = if session_accepted || resume_token_valid || auto_accept_policy {
                true
            } else {
                let (tx, rx) = oneshot::channel();
                {
                    let mut pending = state.pending_incoming.lock().await;
                    pending.insert(
                        transfer_id.clone(),
                        PendingIncomingEntry {
                            info: PendingIncomingInfo {
                                transfer_id: transfer_id.clone(),
                                sender_hostname: header.sender_hostname.clone(),
                                sender_ip: peer_addr.ip().to_string(),
                                folder_name: "Text Message".to_string(),
                                total_bytes: header.total_bytes,
                                total_files: 1,
                                conflict_mode: header.conflict_mode,
                                received_at_unix_ms: now_unix_ms(),
                                dest_free_bytes: None,
                                low_disk_space: false,
                                nesting_warning: false,
                                payload_kind: PayloadKind::Text,
                                text_preview: header.text_preview.clone(),
                            },
                            responder: tx,
                        },
                    );
                }
                state.notify_ui();

                let decision = tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(290)) => IncomingDecision { accept: false, merge_into_receive_dir: false },
                    ans = rx => ans.unwrap_or(IncomingDecision { accept: false, merge_into_receive_dir: false }),
                };
                {
                    let mut pending = state.pending_incoming.lock().await;
                    pending.remove(&transfer_id);
                }
                state.notify_ui();
                decision.accept
            };

            if !accepted {
                let _ = write_json_frame(
                    &mut stream,
                    &TransferDecision {
                        accepted: false,
                        reason: Some("Text drop declined by receiver".to_string()),
                        pin_required: false,
                    },
                    MAX_HEADER_BYTES,
                )
                .await;
                return Err("Text drop declined by receiver".to_string());
            }

            write_json_frame(
                &mut stream,
                &TransferDecision {
                    accepted: true,
                    reason: None,
                    pin_required: false,
                },
                MAX_HEADER_BYTES,
            )
            .await
            .map_err(|e| format!("Failed sending text accept ACK: {e}"))?;

            let text_payload: TextPayload =
                read_json_frame(&mut stream, MAX_TEXT_BYTES + 4096)
                    .await
                    .map_err(|e| format!("Failed reading text payload: {e}"))?;

            let lower = text_payload.content.trim().to_lowercase();
            let is_url = lower.starts_with("http://") || lower.starts_with("https://");
            let bytes_len = text_payload.content.len() as u64;

            {
                let mut clips = state.recent_clips.write().await;
                clips.insert(
                    0,
                    ReceivedClip {
                        id: generate_id("clip"),
                        sender_hostname: header.sender_hostname.clone(),
                        sender_ip: peer_addr.ip().to_string(),
                        content: text_payload.content,
                        is_url,
                        received_at_unix_ms: now_unix_ms(),
                    },
                );
                clips.truncate(30);
            }
            state.notify_ui();

            let res = TransferResult {
                ok: true,
                files_written: 1,
                files_skipped: 0,
                bytes_written: bytes_len,
                error: None,
                blake3_verified: false,
            };
            let _ = write_json_frame(&mut stream, &res, MAX_HEADER_BYTES).await;
            last_result = Some(res);
            continue;
        }

        let dest_root = state.receive_dir.read().await.clone();
        let dest_free_bytes = crate::storage::available_disk_space_bytes(&dest_root);
        let low_disk_space = dest_free_bytes
            .map(|free| free < header.total_bytes)
            .unwrap_or(false);
        let nesting_warning = dest_root
            .file_name()
            .map(|n| n.to_string_lossy().eq_ignore_ascii_case(&header.folder_name))
            .unwrap_or(false)
            && dest_root.parent().is_some();

        let mut tx_state = ActiveTransferState::new(
            transfer_id.clone(),
            TransferDirection::Receive,
            TransferPhase::WaitingAccept,
            format!("{} ({})", header.sender_hostname, peer_addr.ip()),
            header.folder_name.clone(),
            header.total_bytes,
            header.total_files,
        );
        tx_state.peer_ip = Some(peer_addr.ip().to_string());
        tx_state.conflict_mode = header.conflict_mode;
        tx_state.use_zstd = header.use_zstd;
        tx_state.verify_blake3 = header.verify_blake3;

        let transfer = state.register_active_transfer(Arc::new(tx_state)).await;

        let decision: IncomingDecision = if let Some(merge_flag) = preflight_grant {
            IncomingDecision {
                accept: true,
                merge_into_receive_dir: merge_flag,
            }
        } else if session_accepted || resume_token_valid || auto_accept_policy {
            IncomingDecision {
                accept: true,
                merge_into_receive_dir: nesting_warning,
            }
        } else {
            let (tx, rx) = oneshot::channel();
            {
                let mut pending = state.pending_incoming.lock().await;
                pending.insert(
                    transfer_id.clone(),
                    PendingIncomingEntry {
                        info: PendingIncomingInfo {
                            transfer_id: transfer_id.clone(),
                            sender_hostname: header.sender_hostname.clone(),
                            sender_ip: peer_addr.ip().to_string(),
                            folder_name: header.folder_name.clone(),
                            total_bytes: header.total_bytes,
                            total_files: header.total_files,
                            conflict_mode: header.conflict_mode,
                            received_at_unix_ms: now_unix_ms(),
                            dest_free_bytes,
                            low_disk_space,
                            nesting_warning,
                            payload_kind: PayloadKind::Folder,
                            text_preview: None,
                        },
                        responder: tx,
                    },
                );
            }
            state.notify_ui();

            let mut accept_cancel_rx = transfer.subscribe_cancel();
            let decision_wait = tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(290)) => IncomingDecision { accept: false, merge_into_receive_dir: false },
                _ = accept_cancel_rx.changed() => IncomingDecision { accept: false, merge_into_receive_dir: false },
                ans = rx => ans.unwrap_or(IncomingDecision { accept: false, merge_into_receive_dir: false }),
            };

            {
                let mut pending = state.pending_incoming.lock().await;
                pending.remove(&transfer_id);
            }
            state.notify_ui();

            decision_wait
        };

        if !decision.accept {
            let reason = if transfer.is_cancelled() {
                "Transfer cancelled"
            } else {
                "Declined by receiver"
            };
            let _ = write_json_frame(
                &mut stream,
                &TransferDecision {
                    accepted: false,
                    reason: Some(reason.to_string()),
                    pin_required: false,
                },
                MAX_HEADER_BYTES,
            )
            .await;
            if transfer.is_cancelled() {
                transfer.set_error(reason.to_string()).await;
            } else {
                transfer.set_phase(TransferPhase::Declined).await;
            }
            state.finish_active_transfer(&transfer_id).await;
            return Err(reason.to_string());
        }

        let effective_dest_root = if decision.merge_into_receive_dir {
            dest_root
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| dest_root.clone())
        } else {
            dest_root.clone()
        };

        if let Some(ref tok) = header.resume_token {
            let exp = now_unix_ms() + RESUME_TOKEN_TTL_MS;
            {
                let mut tokens = state.accepted_resume_tokens.lock().await;
                tokens.insert(tok.clone(), exp);
            }
            {
                let mut grants = state.preflight_grants.lock().await;
                grants.insert(tok.clone(), (exp, decision.merge_into_receive_dir));
            }
        }

        let mut cancel_rx = transfer.subscribe_cancel();
        if let Err(e) = write_json_frame_cancellable(
            &mut stream,
            &TransferDecision {
                accepted: true,
                reason: None,
                pin_required: false,
            },
            Some(&mut cancel_rx),
            MAX_HEADER_BYTES,
        )
        .await
        {
            let msg = format!("Failed sending accept ACK: {e}");
            transfer.set_error(msg.clone()).await;
            state.finish_active_transfer(&transfer_id).await;
            return Err(msg);
        }

        // Preflight-only mode checks manifest and exits cleanly before transfer begins.
        if header.preflight_only {
            let manifest: Vec<ManifestFile> = read_manifest_frame_cancellable(
                &mut stream,
                header.manifest_compressed,
                Some(&mut cancel_rx),
            )
            .await
            .map_err(|e| format!("Failed reading preflight manifest: {e}"))?;

            let dest_for_check = effective_dest_root.clone();
            let c_mode = header.conflict_mode;
            let resp = tokio::task::spawn_blocking(move || {
                check_manifest_against_dest_sync(&dest_for_check, &manifest, c_mode)
            })
            .await
            .map_err(|e| format!("Manifest check panicked: {e}"))?
            .map_err(|e| format!("Manifest path rejected: {e}"))?;

            write_manifest_frame_cancellable(
                &mut stream,
                &resp,
                header.manifest_compressed,
                Some(&mut cancel_rx),
            )
            .await
            .map_err(|e| format!("Failed sending preflight response: {e}"))?;

            // Remove transient preflight entry from active_transfers without adding history noise.
            {
                let mut active = state.active_transfers.write().await;
                active.remove(&transfer_id);
            }
            state.notify_ui();
            continue;
        }

        session_accepted = true;
        let mut manifest_skipped_files = 0u64;
        let mut manifest_exchanged_empty = false;

        if header.has_manifest
            && matches!(
                header.conflict_mode,
                ConflictMode::SkipIdentical | ConflictMode::SyncNewer
            )
        {
            let manifest: Vec<ManifestFile> = match read_manifest_frame_cancellable(
                &mut stream,
                header.manifest_compressed,
                Some(&mut cancel_rx),
            )
            .await
            {
                Ok(m) => m,
                Err(e) => {
                    let msg = format!("Failed reading resume manifest: {e}");
                    transfer.set_error(msg.clone()).await;
                    state.finish_active_transfer(&transfer_id).await;
                    return Err(msg);
                }
            };

            let dest_for_check = effective_dest_root.clone();
            let c_mode = header.conflict_mode;
            let check_res = tokio::task::spawn_blocking(move || {
                check_manifest_against_dest_sync(&dest_for_check, &manifest, c_mode)
            })
            .await
            .map_err(|e| format!("Manifest check panicked: {e}"))?
            .map_err(|e| format!("Manifest path rejected: {e}"));

            let resp = match check_res {
                Ok(r) => r,
                Err(msg) => {
                    transfer.set_error(msg.clone()).await;
                    let _ = write_json_frame(
                        &mut stream,
                        &TransferResult {
                            ok: false,
                            files_written: 0,
                            files_skipped: 0,
                            bytes_written: 0,
                            error: Some(msg.clone()),
                            blake3_verified: false,
                        },
                        MAX_HEADER_BYTES,
                    )
                    .await;
                    state.finish_active_transfer(&transfer_id).await;
                    return Err(msg);
                }
            };

            manifest_skipped_files = resp.already_present_files;
            manifest_exchanged_empty = resp.needed_files.is_empty();
            if resp.already_present_files > 0 || resp.already_present_bytes > 0 {
                transfer
                    .apply_resume_baseline(resp.already_present_files, resp.already_present_bytes)
                    .await;
            }

            if let Err(e) = write_manifest_frame_cancellable(
                &mut stream,
                &resp,
                header.manifest_compressed,
                Some(&mut cancel_rx),
            )
            .await
            {
                let msg = format!("Failed sending resume manifest ACK: {e}");
                transfer.set_error(msg.clone()).await;
                state.finish_active_transfer(&transfer_id).await;
                return Err(msg);
            }
        }

        transfer.set_phase(TransferPhase::Active).await;

        let result = if manifest_exchanged_empty {
            // Drain single 0u32 EOF chunk sentinel directly without touching disk/zstd.
            let mut len_buf = [0u8; 4];
            let sentinel_res = io_cancellable(
                async {
                    stream.read_exact(&mut len_buf).await?;
                    Ok(())
                },
                Some(&mut cancel_rx),
                IDLE_IO_TIMEOUT_SECS,
                "Empty tar sentinel read",
            )
            .await;

            if let Err(e) = sentinel_res {
                let msg = format!("Network read error during resume short-circuit: {e}");
                transfer.set_error(msg.clone()).await;
                TransferResult {
                    ok: false,
                    files_written: 0,
                    files_skipped: manifest_skipped_files,
                    bytes_written: 0,
                    error: Some(msg),
                    blake3_verified: false,
                }
            } else {
                if header.verify_blake3 {
                    if let Err(e) = read_json_frame_cancellable::<TcpStream, Vec<FileChecksum>>(
                        &mut stream,
                        Some(&mut cancel_rx),
                        MAX_MANIFEST_BYTES,
                        IDLE_IO_TIMEOUT_SECS.max(60),
                    )
                    .await
                    {
                        let msg = format!("Failed reading empty checksum frame: {e}");
                        transfer.set_error(msg.clone()).await;
                        TransferResult {
                            ok: false,
                            files_written: 0,
                            files_skipped: manifest_skipped_files,
                            bytes_written: 0,
                            error: Some(msg),
                            blake3_verified: false,
                        }
                    } else {
                        transfer.blake3_verified.store(true, Ordering::Release);
                        transfer.set_phase(TransferPhase::Completed).await;
                        TransferResult {
                            ok: true,
                            files_written: 0,
                            files_skipped: manifest_skipped_files,
                            bytes_written: 0,
                            error: None,
                            blake3_verified: true,
                        }
                    }
                } else {
                    transfer.set_phase(TransferPhase::Completed).await;
                    TransferResult {
                        ok: true,
                        files_written: 0,
                        files_skipped: manifest_skipped_files,
                        bytes_written: 0,
                        error: None,
                        blake3_verified: false,
                    }
                }
            }
        } else {
            let (mut duplex_tx, duplex_rx) = tokio::io::duplex(DUPLEX_BUFFER_SIZE);
            let transfer_clone = Arc::clone(&transfer);
            let dest_clone = effective_dest_root.clone();
            let conflict_mode = header.conflict_mode;
            let use_zstd = header.use_zstd;
            let verify_blake3 = header.verify_blake3;

            let extract_handle = tokio::task::spawn_blocking(move || {
                let sync_bridge = SyncIoBridge::new(duplex_rx);
                let buf_reader = BufReader::with_capacity(IO_BUFFER_SIZE, sync_bridge);
                extract_tar_stream_with_options_sync(
                    buf_reader,
                    &dest_clone,
                    conflict_mode,
                    Some(&transfer_clone),
                    use_zstd,
                    verify_blake3,
                )
            });

            let read_res =
                read_chunked_tar_to_duplex(&mut stream, &mut duplex_tx, &transfer).await;
            drop(duplex_tx);

            let extract_res = extract_handle
                .await
                .map_err(|e| format!("Extraction task panicked: {e}"))?;

            match (extract_res, read_res) {
                (Ok((stats, receiver_checksums)), Ok(())) => {
                    let mut blake_err: Option<String> = None;
                    if header.verify_blake3 {
                        match read_json_frame_cancellable::<TcpStream, Vec<FileChecksum>>(
                            &mut stream,
                            Some(&mut cancel_rx),
                            MAX_MANIFEST_BYTES,
                            IDLE_IO_TIMEOUT_SECS.max(60),
                        )
                        .await
                        {
                            Ok(expected_list) => {
                                let actual_map: HashMap<String, String> = receiver_checksums
                                    .into_iter()
                                    .map(|c| (c.rel_path, c.blake3_hex))
                                    .collect();
                                for exp in expected_list {
                                    if actual_map.get(&exp.rel_path) != Some(&exp.blake3_hex) {
                                        if let Ok(san) = sanitize_relative_path(&exp.rel_path) {
                                            let _ = fs::remove_file(to_windows_long_path(
                                                &effective_dest_root.join(san),
                                            ));
                                        }
                                        blake_err = Some(format!(
                                            "BLAKE3 checksum mismatch on '{}'",
                                            exp.rel_path
                                        ));
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                blake_err = Some(format!("Failed reading BLAKE3 checksums: {e}"));
                            }
                        }
                    }

                    if let Some(msg) = blake_err {
                        transfer.set_error(msg.clone()).await;
                        TransferResult {
                            ok: false,
                            files_written: stats.files_written,
                            files_skipped: stats.files_skipped + manifest_skipped_files,
                            bytes_written: stats.bytes_written,
                            error: Some(msg),
                            blake3_verified: false,
                        }
                    } else {
                        if header.verify_blake3 {
                            transfer.blake3_verified.store(true, Ordering::Release);
                        }
                        transfer.set_phase(TransferPhase::Completed).await;
                        TransferResult {
                            ok: true,
                            files_written: stats.files_written,
                            files_skipped: stats.files_skipped + manifest_skipped_files,
                            bytes_written: stats.bytes_written,
                            error: None,
                            blake3_verified: header.verify_blake3,
                        }
                    }
                }
                (Err(e), _) => {
                    let msg = format!("Extraction rejected/failed: {e}");
                    transfer.set_error(msg.clone()).await;
                    TransferResult {
                        ok: false,
                        files_written: 0,
                        files_skipped: manifest_skipped_files,
                        bytes_written: 0,
                        error: Some(msg),
                        blake3_verified: false,
                    }
                }
                (Ok((stats, _)), Err(e)) => {
                    let msg = format!("Network read error during transfer: {e}");
                    transfer.set_error(msg.clone()).await;
                    TransferResult {
                        ok: false,
                        files_written: stats.files_written,
                        files_skipped: stats.files_skipped + manifest_skipped_files,
                        bytes_written: stats.bytes_written,
                        error: Some(msg),
                        blake3_verified: false,
                    }
                }
            }
        };

        let _ = write_json_frame(&mut stream, &result, MAX_HEADER_BYTES).await;
        state.finish_active_transfer(&transfer_id).await;
        crate::storage::save_queue(&state).await;

        let ok = result.ok;
        let err_msg = result.error.clone();
        last_result = Some(result);

        if !ok {
            return Err(err_msg.unwrap_or_else(|| "Transfer failed".to_string()));
        }
    }

    last_result.ok_or_else(|| "Connection closed without transfer".to_string())
}

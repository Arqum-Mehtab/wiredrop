use crate::power::KeepAwakeGuard;
use crate::protocol::{
    ActiveTransferState, AppState, ConflictMode, ManifestFile, ManifestResponse,
    PendingIncomingEntry, PendingIncomingInfo, QueuedFolderItem, TransferDecision,
    TransferDirection, TransferHeader, TransferPhase, TransferResult, DUPLEX_BUFFER_SIZE,
    IDLE_IO_TIMEOUT_SECS, IO_BUFFER_SIZE, MAX_HEADER_BYTES, MAX_MANIFEST_BYTES,
    RECONNECT_MAX_DURATION_SECS, RECONNECT_RETRY_INTERVAL_SECS, RESUME_TOKEN_TTL_MS, generate_id,
    now_unix_ms,
};
use socket2::{SockRef, TcpKeepalive};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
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

/// Enable `TCP_NODELAY` and TCP keepalive (10s idle, 3s interval) so Windows detects dead
/// half-open peers quickly after sleep or cable unplug.
pub fn configure_tcp_keepalive(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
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

/// Scan a directory (or single file) to compute file count and total payload bytes.
pub fn scan_folder_sync(root: &Path) -> io::Result<FolderStats> {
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

    let mut stack = vec![long_root];
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;

    while let Some(dir) = stack.pop() {
        for entry_res in fs::read_dir(&dir)? {
            let entry = entry_res?;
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

fn path_to_tar_slash_string(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Walk `source_root` and produce the exact file manifest (`rel_path` + `size`) used for
/// skip-before-send resume. Checks `transfer.is_cancelled()` during traversal so large scans
/// abort immediately on cancel.
pub fn collect_manifest_sync(
    source_root: &Path,
    archive_root_name: &str,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<(Vec<ManifestFile>, u64)> {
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
    let mut total_bytes = 0u64;

    if root_meta.is_file() {
        let len = root_meta.len();
        files.push(ManifestFile {
            rel_path: path_to_tar_slash_string(&clean_root_name),
            size: len,
        });
        return Ok((files, len));
    }
    if !root_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Selected path is neither a file nor a directory",
        ));
    }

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
            if let Some(t) = transfer {
                if t.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Transfer cancelled",
                    ));
                }
            }
            let entry = entry_res?;
            let child_fs = to_windows_long_path(&entry.path());
            let md = fs::symlink_metadata(&child_fs)?;
            if md.file_type().is_symlink() {
                continue;
            }
            let child_rel = dir_rel.join(entry.file_name());
            children.push((child_fs, child_rel, md));
        }
        children.sort_by(|a, b| a.1.cmp(&b.1));

        for (child_fs, child_rel, md) in children {
            if md.is_dir() {
                stack.push((child_fs, child_rel));
            } else if md.is_file() {
                let len = md.len();
                total_bytes += len;
                files.push(ManifestFile {
                    rel_path: path_to_tar_slash_string(&child_rel),
                    size: len,
                });
            }
        }
    }

    Ok((files, total_bytes))
}

/// Compare an incoming manifest against `dest_root` on disk, returning only files that are
/// missing or have a mismatched size (incomplete `.wiredrop.part` files are never counted).
pub fn check_manifest_against_dest_sync(
    dest_root: &Path,
    files: &[ManifestFile],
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
        let target = dest_root.join(&rel);
        let long_target = to_windows_long_path(&target);
        if let Ok(md) = fs::metadata(&long_target) {
            if md.is_file() && md.len() == mf.size {
                already_present_files += 1;
                already_present_bytes += mf.size;
                continue;
            }
        }
        needed_files.push(mf.rel_path.clone());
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
            append_single_file(&mut builder, &long_source, &rel, &root_meta, transfer)?;
            if let Some(t) = transfer {
                t.inc_files_completed();
            }
        }
        builder.finish()?;
        builder.into_inner()?.flush()?;
        return Ok(());
    }

    let root_rel_slash = path_to_tar_slash_string(&clean_root_name);
    append_dir_entry(&mut builder, &root_rel_slash, &root_meta)?;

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
                append_dir_entry(&mut builder, &tar_name, &md)?;
                stack.push((child_fs, child_rel));
            } else if md.is_file() {
                let should_send = only_files.map(|s| s.contains(&tar_name)).unwrap_or(true);
                if !should_send {
                    continue;
                }
                if let Some(t) = transfer {
                    t.try_set_current_file(&tar_name);
                }
                append_single_file(&mut builder, &child_fs, &tar_name, &md, transfer)?;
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

fn append_dir_entry<W: Write>(
    builder: &mut Builder<W>,
    tar_name: &str,
    meta: &fs::Metadata,
) -> io::Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    if let Ok(mtime) = meta.modified() {
        if let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH) {
            header.set_mtime(dur.as_secs());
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
    meta: &fs::Metadata,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<()> {
    let file = File::open(fs_path)?;
    let actual_len = file.metadata().map(|m| m.len()).unwrap_or_else(|_| meta.len());
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(actual_len);
    header.set_mode(0o644);
    if let Ok(mtime) = meta.modified() {
        if let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH) {
            header.set_mtime(dur.as_secs());
        }
    }
    let reader = CountingReader {
        inner: file,
        transfer,
    };
    builder.append_data(&mut header, tar_name, reader)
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

/// Extract an incoming tar stream into `dest_root` atomically via `.wiredrop.part` files,
/// with path traversal protection, Windows long-path support, and `ConflictMode` handling.
pub fn extract_tar_stream_sync<R: Read>(
    reader: R,
    dest_root: &Path,
    conflict_mode: ConflictMode,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<ExtractStats> {
    let long_root = to_windows_long_path(dest_root);
    fs::create_dir_all(&long_root)?;

    let mut archive = Archive::new(reader);
    let mut created_dirs: HashSet<PathBuf> = HashSet::with_capacity(256);
    created_dirs.insert(dest_root.to_path_buf());

    let mut scratch = vec![0u8; 256 * 1024];
    let mut files_written = 0u64;
    let mut files_skipped = 0u64;
    let mut bytes_written = 0u64;

    let entries = archive.entries()?;
    for entry_res in entries {
        if let Some(t) = transfer {
            if t.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled",
                ));
            }
        }
        let mut entry = entry_res?;
        let raw_bytes = entry.path_bytes();
        let raw_str = String::from_utf8(raw_bytes.to_vec()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Tar entry path is not valid UTF-8",
            )
        })?;

        let rel_path = sanitize_relative_path(&raw_str)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        if rel_path.as_os_str().is_empty() {
            continue;
        }

        let target_path = dest_root.join(&rel_path);
        let entry_type = entry.header().entry_type();

        if entry_type.is_dir() {
            ensure_dir_cached(&target_path, &mut created_dirs)?;
            continue;
        }

        if !(entry_type.is_file() || entry_type == EntryType::Continuous) {
            continue;
        }

        if let Some(parent) = target_path.parent() {
            ensure_dir_cached(parent, &mut created_dirs)?;
        }

        let rel_display = path_to_tar_slash_string(&rel_path);
        if let Some(t) = transfer {
            t.try_set_current_file(&rel_display);
        }

        let entry_size = entry.header().size()?;
        let long_target = to_windows_long_path(&target_path);

        if matches!(conflict_mode, ConflictMode::SkipIdentical) {
            if let Ok(existing) = fs::metadata(&long_target) {
                if existing.is_file() && existing.len() == entry_size {
                    files_skipped += 1;
                    if let Some(t) = transfer {
                        t.add_bytes(entry_size);
                        t.inc_files_skipped();
                        t.inc_files_completed();
                    }
                    continue;
                }
            }
        }

        let part_path = part_path_for(&target_path);
        let long_part = to_windows_long_path(&part_path);

        let mut out_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&long_part)?;

        let mut entry_bytes_written = 0u64;
        loop {
            if let Some(t) = transfer {
                if t.is_cancelled() {
                    drop(out_file);
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Transfer cancelled",
                    ));
                }
            }
            let n = entry.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            out_file.write_all(&scratch[..n])?;
            entry_bytes_written += n as u64;
            bytes_written += n as u64;
            if let Some(t) = transfer {
                t.add_bytes(n as u64);
            }
        }
        out_file.flush()?;
        drop(out_file);

        if entry_bytes_written != entry_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "Incomplete file '{}': wrote {entry_bytes_written} of {entry_size} bytes",
                    rel_display
                ),
            ));
        }

        promote_part_file(&long_part, &long_target)?;

        files_written += 1;
        if let Some(t) = transfer {
            t.inc_files_completed();
        }
    }

    Ok(ExtractStats {
        files_written,
        files_skipped,
        bytes_written,
    })
}

async fn io_cancellable<F, T>(
    fut: F,
    cancel_rx: Option<&mut watch::Receiver<bool>>,
    timeout_secs: u64,
    op_label: &str,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    if let Some(rx) = cancel_rx {
        if *rx.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Transfer cancelled",
            ));
        }
        tokio::select! {
            _ = rx.changed() => {
                Err(io::Error::new(io::ErrorKind::Interrupted, "Transfer cancelled"))
            }
            res = tokio::time::timeout(Duration::from_secs(timeout_secs), fut) => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{op_label} timed out after {timeout_secs}s (link stalled)"),
                    )),
                }
            }
        }
    } else {
        match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
            Ok(inner) => inner,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{op_label} timed out after {timeout_secs}s (link stalled)"),
            )),
        }
    }
}

pub async fn write_json_frame<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    msg: &T,
) -> io::Result<()> {
    write_json_frame_cancellable(writer, msg, None, MAX_HEADER_BYTES).await
}

pub async fn write_json_frame_cancellable<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    msg: &T,
    mut cancel_rx: Option<&mut watch::Receiver<bool>>,
    max_bytes: usize,
) -> io::Result<()> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if payload.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON frame exceeds maximum allowed size",
        ));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    io_cancellable(
        async {
            writer.write_all(&len_bytes).await?;
            writer.write_all(&payload).await?;
            writer.flush().await
        },
        cancel_rx.as_deref_mut(),
        IDLE_IO_TIMEOUT_SECS,
        "Socket write",
    )
    .await
}

pub async fn read_json_frame<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
) -> io::Result<T> {
    read_json_frame_cancellable(reader, None, MAX_HEADER_BYTES, IDLE_IO_TIMEOUT_SECS).await
}

pub async fn read_json_frame_cancellable<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    mut cancel_rx: Option<&mut watch::Receiver<bool>>,
    max_bytes: usize,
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
        "Socket read",
    )
    .await?;

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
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
        cancel_rx,
        IDLE_IO_TIMEOUT_SECS,
        "Socket read",
    )
    .await?;

    serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid JSON frame: {e}")))
}

/// Reads an optional JSON frame; returns `Ok(None)` when a 4-byte `0` sentinel or clean EOF arrives.
pub async fn read_optional_json_frame<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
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

pub async fn write_chunked_tar_from_duplex<W: AsyncWrite + Unpin>(
    duplex_rx: &mut tokio::io::DuplexStream,
    writer: &mut W,
    transfer: Option<&ActiveTransferState>,
) -> io::Result<()> {
    let mut cancel_rx = transfer.map(|t| t.subscribe_cancel());
    let mut buf = vec![0u8; 256 * 1024];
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
            duplex_rx.read(&mut buf),
            cancel_rx.as_mut(),
            IDLE_IO_TIMEOUT_SECS,
            "Tar producer read",
        )
        .await?;
        if n == 0 {
            break;
        }
        io_cancellable(
            async {
                writer.write_all(&(n as u32).to_be_bytes()).await?;
                writer.write_all(&buf[..n]).await
            },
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
    let mut buf = vec![0u8; 256 * 1024];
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
    let (folder_name, known_bytes, known_files) = match precomputed_stats {
        Some((name, b, f)) => (name, b, f),
        None => {
            let name = folder_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "WireDrop_Folder".to_string());
            (name, 0, 0)
        }
    };

    let transfer = Arc::new(ActiveTransferState::new(
        transfer_id.clone(),
        TransferDirection::Send,
        TransferPhase::Scanning,
        peer_label,
        folder_name.clone(),
        known_bytes,
        known_files,
    ));
    state.register_active_transfer(Arc::clone(&transfer)).await;

    let res = send_one_folder_on_existing_state(
        state,
        &transfer,
        stream,
        folder_path,
        &folder_name,
        conflict_mode,
        resume_token,
    )
    .await;

    match &res {
        Ok(result) if result.ok => {
            transfer.set_phase(TransferPhase::Completed).await;
        }
        Ok(result) => {
            let msg = result
                .error
                .clone()
                .unwrap_or_else(|| "Peer reported transfer failure".to_string());
            transfer.set_error(msg).await;
        }
        Err(err) => {
            if err.contains("Declined") {
                transfer.set_phase(TransferPhase::Declined).await;
            } else {
                transfer.set_error(err.clone()).await;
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
) -> Result<TransferResult, String> {
    if transfer.is_cancelled() {
        return Err("Transfer cancelled".to_string());
    }

    transfer.set_phase(TransferPhase::Scanning).await;
    transfer.reset_progress_for_attempt().await;
    transfer.clear_error().await;

    let scan_path = folder_path.to_path_buf();
    let name_for_scan = folder_name.to_string();
    let scan_transfer = Arc::clone(transfer);

    let (manifest_opt, total_files, total_bytes) =
        if matches!(conflict_mode, ConflictMode::SkipIdentical) {
            let (files, bytes) = tokio::task::spawn_blocking(move || {
                collect_manifest_sync(&scan_path, &name_for_scan, Some(&scan_transfer))
            })
            .await
            .map_err(|e| format!("Scan task failed: {e}"))?
            .map_err(|e| format!("Failed to scan folder: {e}"))?;
            let count = files.len() as u64;
            (Some(files), count, bytes)
        } else {
            let stats = tokio::task::spawn_blocking(move || scan_folder_sync(&scan_path))
                .await
                .map_err(|e| format!("Scan task failed: {e}"))?
                .map_err(|e| format!("Failed to scan folder: {e}"))?;
            (None, stats.total_files, stats.total_bytes)
        };

    transfer.total_bytes.store(total_bytes, Ordering::Relaxed);
    transfer.total_files.store(total_files, Ordering::Relaxed);
    transfer.set_phase(TransferPhase::WaitingAccept).await;

    let has_manifest = manifest_opt.as_ref().map(|m| !m.is_empty()).unwrap_or(false);
    let header = TransferHeader {
        transfer_id: transfer.transfer_id.clone(),
        sender_hostname: state.hostname.clone(),
        folder_name: folder_name.to_string(),
        total_bytes,
        total_files,
        conflict_mode,
        resume_token,
        has_manifest,
    };

    let mut cancel_rx = transfer.subscribe_cancel();
    write_json_frame_cancellable(stream, &header, Some(&mut cancel_rx), MAX_HEADER_BYTES)
        .await
        .map_err(|e| format!("Failed to send handshake header: {e}"))?;

    let decision: TransferDecision =
        read_json_frame_cancellable(stream, Some(&mut cancel_rx), MAX_HEADER_BYTES, 300)
            .await
            .map_err(|e| {
                if e.kind() == io::ErrorKind::Interrupted {
                    "Transfer cancelled".to_string()
                } else if e.kind() == io::ErrorKind::TimedOut {
                    "Timed out waiting for peer to accept transfer".to_string()
                } else {
                    format!("Failed to read peer decision: {e}")
                }
            })?;

    if !decision.accepted {
        return Err(format!(
            "Declined by peer: {}",
            decision.reason.unwrap_or_else(|| "User declined".to_string())
        ));
    }

    let mut needed_set: Option<HashSet<String>> = None;
    if let Some(manifest) = manifest_opt {
        if !manifest.is_empty() {
            write_json_frame_cancellable(
                stream,
                &manifest,
                Some(&mut cancel_rx),
                MAX_MANIFEST_BYTES,
            )
            .await
            .map_err(|e| format!("Failed sending resume manifest: {e}"))?;

            let resp: ManifestResponse = read_json_frame_cancellable(
                stream,
                Some(&mut cancel_rx),
                MAX_MANIFEST_BYTES,
                60,
            )
            .await
            .map_err(|e| format!("Failed reading resume manifest response: {e}"))?;

            if resp.already_present_files > 0 || resp.already_present_bytes > 0 {
                transfer
                    .apply_resume_baseline(resp.already_present_files, resp.already_present_bytes)
                    .await;
            }
            needed_set = Some(resp.needed_files.into_iter().collect());
        }
    }

    transfer.set_phase(TransferPhase::Active).await;

    let (duplex_tx, mut duplex_rx) = tokio::io::duplex(DUPLEX_BUFFER_SIZE);

    let src_clone = folder_path.to_path_buf();
    let name_clone = folder_name.to_string();
    let transfer_clone = Arc::clone(transfer);

    let tar_handle = tokio::task::spawn_blocking(move || {
        let sync_bridge = SyncIoBridge::new(duplex_tx);
        let buf_writer = BufWriter::with_capacity(IO_BUFFER_SIZE, sync_bridge);
        write_folder_tar_filtered_sync(
            &src_clone,
            &name_clone,
            buf_writer,
            Some(&transfer_clone),
            needed_set.as_ref(),
        )
    });

    let mut async_writer = tokio::io::BufWriter::with_capacity(IO_BUFFER_SIZE, stream);
    let write_res =
        write_chunked_tar_from_duplex(&mut duplex_rx, &mut async_writer, Some(transfer)).await;
    let stream_ref = async_writer.into_inner();
    drop(duplex_rx);

    let tar_res = tar_handle
        .await
        .map_err(|e| format!("Tar builder task panicked: {e}"))?;

    if transfer.is_cancelled() {
        return Err("Transfer cancelled".to_string());
    }
    write_res.map_err(|e| format!("TCP write error: {e}"))?;
    tar_res.map_err(|e| format!("Failed building tar stream: {e}"))?;

    let result: TransferResult = read_json_frame_cancellable(
        stream_ref,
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
        || lower.contains("does not exist")
        || lower.contains("path traversal")
        || lower.contains("cannot be empty")
        || lower.contains("invalid"))
}

/// Persistent queue worker that sends queued folders sequentially on one persistent TCP
/// connection per peer, with automatic reconnect & fast manifest resume on sleep/drop.
pub async fn run_queue_worker(state: Arc<AppState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut persistent_conn: Option<(SocketAddr, TcpStream)> = None;

    loop {
        if *shutdown_rx.borrow() {
            if let Some((_, mut stream)) = persistent_conn.take() {
                let _ = write_session_end(&mut stream).await;
            }
            break;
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

        let Ok(ip) = item.peer_ip.parse() else {
            continue;
        };
        let target_addr = SocketAddr::new(ip, item.peer_port);

        let _awake = KeepAwakeGuard::acquire();
        let transfer_id = generate_id("tx");
        let transfer = Arc::new(ActiveTransferState::new(
            transfer_id.clone(),
            TransferDirection::Send,
            TransferPhase::Scanning,
            item.peer_label.clone(),
            item.folder_name.clone(),
            item.total_bytes,
            item.total_files,
        ));
        state.register_active_transfer(Arc::clone(&transfer)).await;

        let resume_token = if item.resume_token.is_empty() {
            generate_id("res")
        } else {
            item.resume_token.clone()
        };

        let started_retries_at = Instant::now();
        let mut attempt = 0u32;
        let mut cancel_rx = transfer.subscribe_cancel();

        loop {
            if *shutdown_rx.borrow() || transfer.is_cancelled() {
                transfer.set_error("Transfer cancelled".to_string()).await;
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
            )
            .await;

            match res {
                Ok(result) if result.ok => {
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
                    transfer.set_error(msg).await;
                    break;
                }
                Err(err) => {
                    let _ = stream.shutdown().await;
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
                    transfer.set_error(err).await;
                    break;
                }
            }
        }

        state.finish_active_transfer(&transfer_id).await;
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
        transfer.set_error("Transfer cancelled".to_string()).await;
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
            transfer.set_error("Transfer cancelled".to_string()).await;
            false
        }
        _ = shutdown_rx.changed() => {
            transfer.set_error("Shutting down".to_string()).await;
            false
        }
    }
}

pub async fn connect_mode_b(addr: SocketAddr) -> Result<TcpStream, String> {
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| {
            format!(
                "Could not reach peer on port {} — click Fix Firewall on the receiving PC",
                addr.port()
            )
        })?
        .map_err(|e| {
            format!(
                "Could not reach peer on port {} — click Fix Firewall on the receiving PC ({e})",
                addr.port()
            )
        })?;
    configure_tcp_keepalive(&stream);
    Ok(stream)
}

/// Run Mode B TCP listener on `0.0.0.0:port`.
pub async fn run_mode_b_receiver(state: Arc<AppState>, mut shutdown_rx: watch::Receiver<bool>) {
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], state.mode_b_port));
    let listener = match bind_reusable_tcp_listener(bind_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("WireDrop Mode B TCP listener failed on {bind_addr}: {e}");
            return;
        }
    };

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                if let Ok((stream, remote_addr)) = accept_res {
                    let state_clone = Arc::clone(&state);
                    let rx_clone = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _ = handle_incoming_tcp_connection(state_clone, stream, remote_addr, rx_clone).await;
                    });
                }
            }
        }
    }
}

/// Handle a persistent Mode B TCP connection that may receive one or multiple folders sequentially.
pub async fn handle_incoming_tcp_connection(
    state: Arc<AppState>,
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<TransferResult, String> {
    configure_tcp_keepalive(&stream);
    let mut session_accepted = false;
    let mut last_result: Option<TransferResult> = None;

    loop {
        let maybe_header: Option<TransferHeader> = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return last_result.ok_or_else(|| "Server shutting down".to_string());
                }
                None
            }
            res = read_optional_json_frame(&mut stream) => {
                res.map_err(|e| format!("Invalid incoming handshake from {remote_addr}: {e}"))?
            }
        };

        let Some(header) = maybe_header else {
            break;
        };

        let _awake = KeepAwakeGuard::acquire();

        let transfer_id = if header.transfer_id.is_empty() {
            generate_id("rx")
        } else {
            format!("rx-{}", header.transfer_id)
        };

        let peer_label = format!("{} ({})", header.sender_hostname, remote_addr.ip());
        let transfer = Arc::new(ActiveTransferState::new(
            transfer_id.clone(),
            TransferDirection::Receive,
            TransferPhase::WaitingAccept,
            peer_label,
            header.folder_name.clone(),
            header.total_bytes,
            header.total_files,
        ));
        state.register_active_transfer(Arc::clone(&transfer)).await;

        let token_preaccepted = if let Some(ref tok) = header.resume_token {
            let now = now_unix_ms();
            let mut tokens = state.accepted_resume_tokens.lock().await;
            tokens.retain(|_, exp| *exp > now);
            tokens.get(tok).map(|exp| *exp > now).unwrap_or(false)
        } else {
            false
        };

        let mut accept_cancel_rx = transfer.subscribe_cancel();
        let accepted = if session_accepted || token_preaccepted || state.auto_accept.load(Ordering::Relaxed) {
            true
        } else if *accept_cancel_rx.borrow() {
            false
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
                            sender_ip: remote_addr.ip().to_string(),
                            folder_name: header.folder_name.clone(),
                            total_bytes: header.total_bytes,
                            total_files: header.total_files,
                            conflict_mode: header.conflict_mode,
                            received_at_unix_ms: now_unix_ms(),
                        },
                        responder: tx,
                    },
                );
            }

            let decision_wait = tokio::select! {
                _ = shutdown_rx.changed() => false,
                _ = accept_cancel_rx.changed() => false,
                _ = tokio::time::sleep(Duration::from_secs(300)) => false,
                ans = rx => ans.unwrap_or(false),
            };

            {
                let mut pending = state.pending_incoming.lock().await;
                pending.remove(&transfer_id);
            }

            if decision_wait {
                if let Some(ref tok) = header.resume_token {
                    let mut tokens = state.accepted_resume_tokens.lock().await;
                    tokens.insert(tok.clone(), now_unix_ms() + RESUME_TOKEN_TTL_MS);
                }
            }

            decision_wait
        };

        if !accepted {
            let reason = if transfer.is_cancelled() {
                "Transfer cancelled"
            } else {
                "Transfer declined by receiver"
            };
            let _ = write_json_frame(
                &mut stream,
                &TransferDecision {
                    accepted: false,
                    reason: Some(reason.to_string()),
                },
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

        session_accepted = true;
        if let Some(ref tok) = header.resume_token {
            let mut tokens = state.accepted_resume_tokens.lock().await;
            tokens.insert(tok.clone(), now_unix_ms() + RESUME_TOKEN_TTL_MS);
        }

        let mut cancel_rx = transfer.subscribe_cancel();
        if let Err(e) = write_json_frame_cancellable(
            &mut stream,
            &TransferDecision {
                accepted: true,
                reason: None,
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

        let dest_root = state.receive_dir.read().await.clone();
        let mut manifest_skipped_files = 0u64;

        if header.has_manifest && matches!(header.conflict_mode, ConflictMode::SkipIdentical) {
            let manifest: Vec<ManifestFile> = match read_json_frame_cancellable(
                &mut stream,
                Some(&mut cancel_rx),
                MAX_MANIFEST_BYTES,
                IDLE_IO_TIMEOUT_SECS,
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

            let dest_for_check = dest_root.clone();
            let check_res = tokio::task::spawn_blocking(move || {
                check_manifest_against_dest_sync(&dest_for_check, &manifest)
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
                        },
                    )
                    .await;
                    state.finish_active_transfer(&transfer_id).await;
                    return Err(msg);
                }
            };

            manifest_skipped_files = resp.already_present_files;
            if resp.already_present_files > 0 || resp.already_present_bytes > 0 {
                transfer
                    .apply_resume_baseline(resp.already_present_files, resp.already_present_bytes)
                    .await;
            }

            if let Err(e) = write_json_frame_cancellable(
                &mut stream,
                &resp,
                Some(&mut cancel_rx),
                MAX_MANIFEST_BYTES,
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

        let (mut duplex_tx, duplex_rx) = tokio::io::duplex(DUPLEX_BUFFER_SIZE);
        let transfer_clone = Arc::clone(&transfer);
        let dest_clone = dest_root.clone();
        let conflict_mode = header.conflict_mode;

        let extract_handle = tokio::task::spawn_blocking(move || {
            let sync_bridge = SyncIoBridge::new(duplex_rx);
            let buf_reader = BufReader::with_capacity(IO_BUFFER_SIZE, sync_bridge);
            extract_tar_stream_sync(buf_reader, &dest_clone, conflict_mode, Some(&transfer_clone))
        });

        let mut async_reader = tokio::io::BufReader::with_capacity(IO_BUFFER_SIZE, &mut stream);
        let read_res =
            read_chunked_tar_to_duplex(&mut async_reader, &mut duplex_tx, &transfer).await;
        drop(duplex_tx);

        let extract_res = extract_handle
            .await
            .map_err(|e| format!("Extraction task panicked: {e}"))?;

        let result = match (extract_res, read_res) {
            (Ok(stats), Ok(())) => {
                transfer.set_phase(TransferPhase::Completed).await;
                TransferResult {
                    ok: true,
                    files_written: stats.files_written,
                    files_skipped: stats.files_skipped + manifest_skipped_files,
                    bytes_written: stats.bytes_written,
                    error: None,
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
                }
            }
            (Ok(stats), Err(e)) => {
                let msg = format!("Network read error during transfer: {e}");
                transfer.set_error(msg.clone()).await;
                TransferResult {
                    ok: false,
                    files_written: stats.files_written,
                    files_skipped: stats.files_skipped + manifest_skipped_files,
                    bytes_written: stats.bytes_written,
                    error: Some(msg),
                }
            }
        };

        let _ = write_json_frame(&mut stream, &result).await;
        state.finish_active_transfer(&transfer_id).await;

        let ok = result.ok;
        let err_msg = result.error.clone();
        last_result = Some(result);

        if !ok {
            return Err(err_msg.unwrap_or_else(|| "Transfer failed".to_string()));
        }
    }

    last_result.ok_or_else(|| "Connection closed without transfer".to_string())
}

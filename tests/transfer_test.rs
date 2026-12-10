use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter as AsyncBufWriter};
use tokio::net::{TcpListener, TcpStream};
use wiredrop::network::resolve_peer_address_input;
use wiredrop::protocol::{
    ActiveTransferState, AppState, AutoAcceptMode, ConflictMode, FavoritePeer, IncomingDecision,
    PayloadKind, QueuedFolderItem, SharedFolder, TransferDecision, TransferDirection,
    TransferHeader, TransferPhase, TransferResult, MAX_HEADER_BYTES,
};
use wiredrop::storage::{
    hash_pin, load_persisted_state_from_dir, save_config_to_dir, save_queue_to_dir,
};
use wiredrop::transfer::{
    collect_manifest_sync, extract_tar_stream_sync, extract_tar_stream_with_options_sync,
    handle_incoming_tcp_connection, read_json_frame, run_queue_worker, sanitize_relative_path,
    scan_folder_cancellable_sync, scan_folder_sync, send_folder_to_peer,
    send_one_folder_on_existing_state, send_text_to_peer, write_folder_tar_from_manifest_sync,
    write_folder_tar_sync, write_json_frame,
};
use wiredrop::web::{build_local_router, build_mode_a_router};

fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn build_test_dataset(base: &Path) -> (PathBuf, Vec<(PathBuf, Vec<u8>)>) {
    let folder_name = "WireDrop #1 & 100% + 🚀";
    let src_root = base.join(folder_name);
    fs::create_dir_all(&src_root).unwrap();

    // Empty subdirectory to verify directory preservation
    fs::create_dir_all(src_root.join("empty_sub_folder")).unwrap();

    let mut binary_payload = vec![0u8; 2_500_000];
    for (i, b) in binary_payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8;
    }

    let specs: Vec<(&str, Vec<u8>)> = vec![
        ("hello #1 & 100% + world.txt", b"Special chars content #&%+".to_vec()),
        (
            "nested dir/café résumé 日本語 файл 🎯.bin",
            b"Unicode & spaces payload \x00\x01\x02\xFF".to_vec(),
        ),
        ("empty_zero_byte.txt", Vec::new()),
        ("large_binary/payload_2.5mb.bin", binary_payload),
        (
            "deep/alpha_segment_01/beta_segment_02/gamma_segment_03/delta_segment_04/epsilon_file #%&+ name.dat",
            b"Long tar path > 100 bytes check!".to_vec(),
        ),
    ];

    let mut files = Vec::new();
    for (rel, data) in specs {
        let rel_path = PathBuf::from(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let full = src_root.join(&rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, &data).unwrap();
        files.push((rel_path, data));
    }

    (src_root, files)
}

#[tokio::test]
async fn mode_b_loopback_transfer_parity_and_skip_identical() {
    let tmp = TempDir::new().unwrap();
    let src_base = tmp.path().join("src");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src_base).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    let (src_root, expected_files) = build_test_dataset(&src_base);
    let folder_name = src_root.file_name().unwrap().to_string_lossy().into_owned();

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(true, Ordering::Relaxed);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = listener.local_addr().unwrap();

    let recv_state_task = Arc::clone(&recv_state);
    let server_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, remote) = listener.accept().await.unwrap();
            let st = Arc::clone(&recv_state_task);
            tokio::spawn(async move {
                let _ = handle_incoming_tcp_connection(st, stream, remote).await;
            });
        }
    });

    let send_state = AppState::new(tmp.path().join("unused_recv"));

    // 1. Initial transfer with SkipIdentical
    let res1 = send_folder_to_peer(
        Arc::clone(&send_state),
        recv_addr,
        "LoopbackPeer".to_string(),
        src_root.clone(),
        ConflictMode::SkipIdentical,
    )
    .await
    .expect("First Mode B transfer should succeed");

    assert!(res1.ok);
    assert_eq!(res1.files_written, expected_files.len() as u64);
    assert_eq!(res1.files_skipped, 0);

    let received_folder = dest_root.join(&folder_name);
    assert!(received_folder.join("empty_sub_folder").is_dir());

    for (rel, _) in &expected_files {
        let src_file = src_root.join(rel);
        let dst_file = received_folder.join(rel);
        assert!(dst_file.is_file(), "Missing destination file: {dst_file:?}");
        assert_eq!(
            sha256_file(&src_file).unwrap(),
            sha256_file(&dst_file).unwrap(),
            "SHA-256 mismatch for {rel:?}"
        );
    }

    // 2. Replace bytes in first destination file with SAME byte length to prove SkipIdentical skips it
    let (first_rel, first_orig_bytes) = &expected_files[0];
    let sentinel = vec![b'X'; first_orig_bytes.len()];
    fs::write(received_folder.join(first_rel), &sentinel).unwrap();

    let res2 = send_folder_to_peer(
        Arc::clone(&send_state),
        recv_addr,
        "LoopbackPeer".to_string(),
        src_root.clone(),
        ConflictMode::SkipIdentical,
    )
    .await
    .expect("Second Mode B transfer (skip_identical) should succeed");

    assert!(res2.ok);
    assert_eq!(res2.files_written, 0);
    assert_eq!(res2.files_skipped, expected_files.len() as u64);
    assert_eq!(
        fs::read(received_folder.join(first_rel)).unwrap(),
        sentinel,
        "SkipIdentical must not overwrite same-size destination file"
    );

    // 3. Transfer with Overwrite must restore original SHA-256
    let res3 = send_folder_to_peer(
        Arc::clone(&send_state),
        recv_addr,
        "LoopbackPeer".to_string(),
        src_root.clone(),
        ConflictMode::Overwrite,
    )
    .await
    .expect("Third Mode B transfer (overwrite) should succeed");

    assert!(res3.ok);
    assert_eq!(res3.files_written, expected_files.len() as u64);
    assert_eq!(res3.files_skipped, 0);
    assert_eq!(
        sha256_file(&src_root.join(first_rel)).unwrap(),
        sha256_file(&received_folder.join(first_rel)).unwrap(),
    );

    server_task.abort();
}

fn build_malicious_tar_with_traversal() -> Vec<u8> {
    // Construct a raw 512-byte ustar header containing "../evil.txt"
    let mut header = [0u8; 512];
    let name = b"../evil.txt";
    header[..name.len()].copy_from_slice(name);
    // mode: 0000644\0
    header[100..108].copy_from_slice(b"0000644\0");
    // uid, gid: 0000000\0
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    // size: 4 bytes ("00000000004\0")
    header[124..136].copy_from_slice(b"00000000004\0");
    // mtime
    header[136..148].copy_from_slice(b"00000000000\0");
    // chksum field filled with spaces before calculation
    header[148..156].copy_from_slice(b"        ");
    // typeflag = '0' (regular file)
    header[156] = b'0';
    // magic "ustar\0" + version "00"
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let sum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk_str = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    let mut tar_bytes = Vec::with_capacity(512 * 4);
    tar_bytes.extend_from_slice(&header);
    let mut data_block = [0u8; 512];
    data_block[..4].copy_from_slice(b"PWN!");
    tar_bytes.extend_from_slice(&data_block);
    // EOF two zero blocks
    tar_bytes.extend_from_slice(&[0u8; 1024]);
    tar_bytes
}

#[tokio::test]
async fn mode_b_rejects_path_traversal_entries() {
    assert!(sanitize_relative_path("../evil.txt").is_err());
    assert!(sanitize_relative_path(r"..\evil.txt").is_err());
    assert!(sanitize_relative_path("safe/../../evil.txt").is_err());
    assert!(sanitize_relative_path("/etc/passwd").is_err());
    assert!(sanitize_relative_path(r"C:\Windows\System32\evil.txt").is_err());
    assert!(sanitize_relative_path(r"\\server\share\evil.txt").is_err());
    assert!(sanitize_relative_path("dir/file #1 & 100% + ok.txt").is_ok());

    let tmp = TempDir::new().unwrap();
    let outer_dir = tmp.path().to_path_buf();
    let dest_root = outer_dir.join("dest_sandbox");
    fs::create_dir_all(&dest_root).unwrap();

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(true, Ordering::Relaxed);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_task = tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        handle_incoming_tcp_connection(recv_state, stream, remote).await
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let header = TransferHeader {
        transfer_id: "malicious-1".to_string(),
        sender_hostname: "Attacker".to_string(),
        folder_name: "evil".to_string(),
        total_bytes: 4,
        total_files: 1,
        conflict_mode: ConflictMode::Overwrite,
        resume_token: None,
        has_manifest: false,
        manifest_compressed: false,
        payload_kind: PayloadKind::Folder,
        text_preview: None,
        pin: None,
        use_zstd: false,
        verify_blake3: false,
        preflight_only: false,
    };
    write_json_frame(&mut client, &header, MAX_HEADER_BYTES).await.unwrap();
    let decision: TransferDecision = read_json_frame(&mut client, MAX_HEADER_BYTES).await.unwrap();
    assert!(decision.accepted);

    let (mut tcp_read, tcp_write) = client.into_split();
    let mut writer = AsyncBufWriter::new(tcp_write);
    let bad_tar = build_malicious_tar_with_traversal();
    writer
        .write_all(&(bad_tar.len() as u32).to_be_bytes())
        .await
        .unwrap();
    writer.write_all(&bad_tar).await.unwrap();
    writer.write_all(&0u32.to_be_bytes()).await.unwrap();
    writer.flush().await.unwrap();
    let mut raw_stream = writer.into_inner();
    let _ = raw_stream.write_all(&0u32.to_be_bytes()).await;

    let result: TransferResult = read_json_frame(&mut tcp_read, MAX_HEADER_BYTES).await.unwrap();
    assert!(!result.ok, "Receiver must reject archive with ../evil.txt");
    let err_msg = result.error.unwrap_or_default();
    assert!(
        err_msg.contains(".."),
        "Expected traversal error message, got: {err_msg}"
    );
    assert!(
        !outer_dir.join("evil.txt").exists(),
        "evil.txt must never be written outside dest_root"
    );

    let recv_res = recv_task.await.unwrap();
    assert!(recv_res.is_err());
}

#[tokio::test]
async fn mode_b_decline_flow_aborts_cleanly() {
    let tmp = TempDir::new().unwrap();
    let src_base = tmp.path().join("src");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src_base).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    let (src_root, _) = build_test_dataset(&src_base);

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(false, Ordering::Relaxed);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_state_clone = Arc::clone(&recv_state);
    tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        let _ = handle_incoming_tcp_connection(recv_state_clone, stream, remote).await;
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let send_handle = tokio::spawn(async move {
        send_folder_to_peer(
            send_state,
            addr,
            "Receiver".to_string(),
            src_root,
            ConflictMode::SkipIdentical,
        )
        .await
    });

    // Wait for pending incoming entry and decline it
    loop {
        let tid_opt = {
            let pending = recv_state.pending_incoming.lock().await;
            pending.keys().next().cloned()
        };
        if let Some(tid) = tid_opt {
            let entry = {
                let mut pending = recv_state.pending_incoming.lock().await;
                pending.remove(&tid).unwrap()
            };
            let _ = entry.responder.send(IncomingDecision {
                accept: false,
                merge_into_receive_dir: false,
            });
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let send_res = send_handle.await.unwrap();
    assert!(send_res.is_err());
    assert!(send_res.unwrap_err().contains("Declined"));
}

#[test]
fn tar_stream_roundtrip_special_chars_and_unicode() {
    let tmp = TempDir::new().unwrap();
    let src_base = tmp.path().join("src");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src_base).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    let (src_root, expected_files) = build_test_dataset(&src_base);
    let folder_name = src_root.file_name().unwrap().to_string_lossy().into_owned();

    let mut tar_buf = Vec::new();
    write_folder_tar_sync(&src_root, &folder_name, &mut tar_buf, None).unwrap();

    let stats = extract_tar_stream_sync(
        io::Cursor::new(tar_buf),
        &dest_root,
        ConflictMode::Overwrite,
        None,
    )
    .unwrap();

    assert_eq!(stats.files_written, expected_files.len() as u64);
    for (rel, _) in &expected_files {
        assert_eq!(
            sha256_file(&src_root.join(rel)).unwrap(),
            sha256_file(&dest_root.join(&folder_name).join(rel)).unwrap()
        );
    }
}

#[tokio::test]
async fn mode_a_http_download_upload_and_traversal_check() {
    let tmp = TempDir::new().unwrap();
    let src_base = tmp.path().join("src");
    let recv_dir = tmp.path().join("recv_root");
    let dl_extract = tmp.path().join("dl_extract");
    fs::create_dir_all(&src_base).unwrap();
    fs::create_dir_all(&recv_dir).unwrap();
    fs::create_dir_all(&dl_extract).unwrap();

    let (src_root, expected_files) = build_test_dataset(&src_base);
    let folder_name = src_root.file_name().unwrap().to_string_lossy().into_owned();
    let stats = scan_folder_sync(&src_root).unwrap();

    let state = AppState::new(recv_dir.clone());
    {
        let mut shares = state.shared_folders.write().await;
        shares.push(SharedFolder {
            id: "share-1".to_string(),
            name: folder_name.clone(),
            path: src_root.to_string_lossy().into_owned(),
            total_files: stats.total_files,
            total_bytes: stats.total_bytes,
            scanning: false,
        });
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_mode_a_router(Arc::clone(&state));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // 1. Mode A HTTP/1.0 streaming .tar download (unchunked raw stream)
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET /api/mode-a/download?id=share-1 HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = Vec::new();
    sock.read_to_end(&mut raw_resp).await.unwrap();

    let header_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response should contain header separator");
    let resp_headers = String::from_utf8_lossy(&raw_resp[..header_end]);
    assert!(resp_headers.starts_with("HTTP/1.0 200 OK"), "{resp_headers}");
    assert!(resp_headers.to_lowercase().contains("content-type: application/x-tar"));
    assert!(resp_headers.contains("filename*=UTF-8''"));

    let tar_body = &raw_resp[header_end + 4..];
    extract_tar_stream_sync(
        io::Cursor::new(tar_body),
        &dl_extract,
        ConflictMode::Overwrite,
        None,
    )
    .unwrap();
    for (rel, _) in &expected_files {
        assert_eq!(
            sha256_file(&src_root.join(rel)).unwrap(),
            sha256_file(&dl_extract.join(&folder_name).join(rel)).unwrap()
        );
    }

    // 2. Mode A HTTP multipart folder upload preserving special chars & Unicode
    let boundary = "WIREDROPBOUNDARY99";
    let payload_bytes = b"Uploaded via Mode A with #&%+ and Unicode!";
    let mut multipart_body = Vec::new();
    multipart_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\nSub #1 & 100%/café + 🎯.txt\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"size\"\r\n\r\n{}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ignored.txt\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            payload_bytes.len()
        )
        .as_bytes(),
    );
    multipart_body.extend_from_slice(payload_bytes);
    multipart_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let req_head = format!(
        "POST /api/mode-a/upload?conflict_mode=skip_identical HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        multipart_body.len()
    );
    let mut up_sock = TcpStream::connect(addr).await.unwrap();
    up_sock.write_all(req_head.as_bytes()).await.unwrap();
    up_sock.write_all(&multipart_body).await.unwrap();
    let mut up_resp = Vec::new();
    up_sock.read_to_end(&mut up_resp).await.unwrap();
    let up_resp_str = String::from_utf8_lossy(&up_resp);
    assert!(up_resp_str.starts_with("HTTP/1.1 200 OK"), "{up_resp_str}");

    let uploaded_file = recv_dir.join("Sub #1 & 100%").join("café + 🎯.txt");
    assert_eq!(fs::read(&uploaded_file).unwrap(), payload_bytes);

    // 3. Mode A upload rejects path traversal
    let bad_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\n../evil_mode_a.txt\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"evil.txt\"\r\n\r\nBAD\r\n--{boundary}--\r\n"
    );
    let bad_head = format!(
        "POST /api/mode-a/upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bad_body.len()
    );
    let mut bad_sock = TcpStream::connect(addr).await.unwrap();
    bad_sock.write_all(bad_head.as_bytes()).await.unwrap();
    bad_sock.write_all(bad_body.as_bytes()).await.unwrap();
    let mut bad_resp = Vec::new();
    bad_sock.read_to_end(&mut bad_resp).await.unwrap();
    let bad_resp_str = String::from_utf8_lossy(&bad_resp);
    assert!(bad_resp_str.starts_with("HTTP/1.1 400 Bad Request"), "{bad_resp_str}");
    assert!(!tmp.path().join("evil_mode_a.txt").exists());

    server.abort();
}

#[tokio::test]
async fn mode_b_persistent_queue_transfers_multiple_folders_on_one_connection() {
    let tmp = TempDir::new().unwrap();
    let src1 = tmp.path().join("QueueFolderOne");
    let src2 = tmp.path().join("QueueFolderTwo & #2");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src1).unwrap();
    fs::create_dir_all(&src2).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    fs::write(src1.join("a.txt"), b"Alpha payload").unwrap();
    fs::write(src2.join("b.bin"), vec![42u8; 64 * 1024]).unwrap();

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(true, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Accept ONLY ONE TCP connection to prove both folders reuse the same persistent socket!
    let recv_clone = Arc::clone(&recv_state);
    let accept_task = tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        handle_incoming_tcp_connection(recv_clone, stream, remote).await
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let worker_state = Arc::clone(&send_state);
    let worker_rx = send_state.shutdown_tx.subscribe();
    let worker_task = tokio::spawn(run_queue_worker(worker_state, worker_rx));

    {
        let mut q = send_state.send_queue.lock().await;
        q.push(QueuedFolderItem {
            id: "q-1".to_string(),
            peer_id: "p1".to_string(),
            peer_label: "Receiver".to_string(),
            peer_ip: addr.ip().to_string(),
            peer_port: addr.port(),
            folder_path: src1.to_string_lossy().into_owned(),
            folder_name: "QueueFolderOne".to_string(),
            total_files: 1,
            total_bytes: 13,
            conflict_mode: ConflictMode::Overwrite,
            resume_token: "res-1".to_string(),
            pin: None,
            use_zstd: false,
            verify_blake3: false,
            added_at_unix_ms: 1,
        });
        q.push(QueuedFolderItem {
            id: "q-2".to_string(),
            peer_id: "p1".to_string(),
            peer_label: "Receiver".to_string(),
            peer_ip: addr.ip().to_string(),
            peer_port: addr.port(),
            folder_path: src2.to_string_lossy().into_owned(),
            folder_name: "QueueFolderTwo & #2".to_string(),
            total_files: 1,
            total_bytes: 64 * 1024,
            conflict_mode: ConflictMode::Overwrite,
            resume_token: "res-2".to_string(),
            pin: None,
            use_zstd: false,
            verify_blake3: false,
            added_at_unix_ms: 2,
        });
    }
    send_state.queue_notify.notify_one();

    for _ in 0..100 {
        if dest_root.join("QueueFolderOne").join("a.txt").exists()
            && dest_root.join("QueueFolderTwo & #2").join("b.bin").exists()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    assert_eq!(
        fs::read(dest_root.join("QueueFolderOne").join("a.txt")).unwrap(),
        b"Alpha payload"
    );
    assert_eq!(
        fs::read(dest_root.join("QueueFolderTwo & #2").join("b.bin")).unwrap(),
        vec![42u8; 64 * 1024]
    );

    let _ = send_state.shutdown_tx.send(true);
    let _ = recv_state.shutdown_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), worker_task).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), accept_task).await;
}

#[tokio::test]
async fn mode_b_pending_incoming_accept_completes_byte_for_byte() {
    let tmp = TempDir::new().unwrap();
    let src_base = tmp.path().join("src");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src_base).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    let (src_root, expected_files) = build_test_dataset(&src_base);
    let folder_name = src_root.file_name().unwrap().to_string_lossy().into_owned();

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(false, Ordering::Relaxed);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_clone = Arc::clone(&recv_state);
    let recv_handle = tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        handle_incoming_tcp_connection(recv_clone, stream, remote).await
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let src_clone = src_root.clone();
    let send_handle = tokio::spawn(async move {
        send_folder_to_peer(
            send_state,
            addr,
            "Receiver".to_string(),
            src_clone,
            ConflictMode::Overwrite,
        )
        .await
    });

    // Wait for pending incoming state to populate, then accept it
    let mut accepted = false;
    for _ in 0..100 {
        let tid_opt = {
            let pending = recv_state.pending_incoming.lock().await;
            pending.keys().next().cloned()
        };
        if let Some(tid) = tid_opt {
            let entry = {
                let mut pending = recv_state.pending_incoming.lock().await;
                pending.remove(&tid).unwrap()
            };
            assert_eq!(entry.info.folder_name, folder_name);
            let _ = entry.responder.send(IncomingDecision {
                accept: true,
                merge_into_receive_dir: false,
            });
            accepted = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(accepted, "Incoming transfer should populate pending_incoming");

    let send_res = send_handle.await.unwrap().expect("Accepted transfer must succeed");
    assert!(send_res.ok);
    assert_eq!(send_res.files_written, expected_files.len() as u64);

    let recv_res = recv_handle.await.unwrap().expect("Receiver should complete");
    assert!(recv_res.ok);

    let received_folder = dest_root.join(&folder_name);
    for (rel, _) in &expected_files {
        assert_eq!(
            sha256_file(&src_root.join(rel)).unwrap(),
            sha256_file(&received_folder.join(rel)).unwrap()
        );
    }
}

#[tokio::test]
async fn mode_b_manifest_skip_before_send_resumes_partial_folder() {
    let tmp = TempDir::new().unwrap();
    let src_base = tmp.path().join("src");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src_base).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    let (src_root, expected_files) = build_test_dataset(&src_base);
    let folder_name = src_root.file_name().unwrap().to_string_lossy().into_owned();
    let dest_folder = dest_root.join(&folder_name);

    // Pre-populate the first 2 files with identical sizes (using sentinel bytes on file 0
    // to prove the sender skips reading/sending it and the receiver never rewrites it),
    // plus 1 file with a mismatched size that MUST be replaced.
    let sentinel0 = vec![b'S'; expected_files[0].1.len()];
    let p0 = dest_folder.join(&expected_files[0].0);
    fs::create_dir_all(p0.parent().unwrap()).unwrap();
    fs::write(&p0, &sentinel0).unwrap();

    let p1 = dest_folder.join(&expected_files[1].0);
    fs::create_dir_all(p1.parent().unwrap()).unwrap();
    fs::write(&p1, &expected_files[1].1).unwrap();

    let p3 = dest_folder.join(&expected_files[3].0);
    fs::create_dir_all(p3.parent().unwrap()).unwrap();
    fs::write(&p3, b"partial-wrong-size").unwrap();

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(true, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_clone = Arc::clone(&recv_state);
    tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        let _ = handle_incoming_tcp_connection(recv_clone, stream, remote).await;
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let res = send_folder_to_peer(
        send_state,
        addr,
        "ResumePeer".to_string(),
        src_root.clone(),
        ConflictMode::SkipIdentical,
    )
    .await
    .expect("Partial resume transfer should succeed");

    assert!(res.ok);
    assert_eq!(res.files_skipped, 2);
    assert_eq!(res.files_written, (expected_files.len() - 2) as u64);

    // Pre-existing same-size file was skipped and never overwritten
    assert_eq!(fs::read(&p0).unwrap(), sentinel0);

    // Remaining files (including mismatched-size file 3) match SHA-256 byte-for-byte
    for (rel, _) in expected_files.iter().skip(1) {
        assert_eq!(
            sha256_file(&src_root.join(rel)).unwrap(),
            sha256_file(&dest_folder.join(rel)).unwrap()
        );
    }
}

#[test]
fn mode_b_atomic_part_preserves_valid_file_on_interrupted_write() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src_atomic");
    let dest_root = tmp.path().join("dest_atomic");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    let payload = vec![0xABu8; 64 * 1024];
    fs::write(src_dir.join("archive.zip"), &payload).unwrap();

    // 1. Complete extraction leaves zero .wiredrop.part files
    let mut full_tar = Vec::new();
    write_folder_tar_sync(&src_dir, "atomic_box", &mut full_tar, None).unwrap();
    extract_tar_stream_sync(
        io::Cursor::new(&full_tar),
        &dest_root,
        ConflictMode::Overwrite,
        None,
    )
    .unwrap();

    let final_file = dest_root.join("atomic_box").join("archive.zip");
    assert_eq!(fs::read(&final_file).unwrap(), payload);
    assert!(!dest_root
        .join("atomic_box")
        .join("archive.zip.wiredrop.part")
        .exists());

    // 2. Write a valid existing file, then simulate an interrupted tar stream mid-file
    let valid_existing = b"VALID_EXISTING_CONTENT";
    fs::write(&final_file, valid_existing).unwrap();

    let truncated_tar = &full_tar[..full_tar.len() / 2];
    let err_res = extract_tar_stream_sync(
        io::Cursor::new(truncated_tar),
        &dest_root,
        ConflictMode::Overwrite,
        None,
    );
    assert!(err_res.is_err(), "Truncated tar stream must fail");
    assert_eq!(
        fs::read(&final_file).unwrap(),
        valid_existing,
        "Interrupted extraction must never overwrite existing valid target"
    );
}

#[tokio::test]
async fn mode_b_cancel_against_stalled_peer_exits_without_duplex_deadlock() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("stalled_src");
    fs::create_dir_all(&src_dir).unwrap();

    // 16 MB payload (> 2 MB duplex + socket buffer) ensures tar_handle fills duplex_tx
    let big_payload = vec![0x5Au8; 16 * 1024 * 1024];
    fs::write(src_dir.join("big_stalled.bin"), &big_payload).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Stalled peer: accepts handshake, then stops reading forever while keeping socket open
    let _stalled_peer = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let _hdr: TransferHeader = read_json_frame(&mut sock, MAX_HEADER_BYTES).await.unwrap();
        write_json_frame(
            &mut sock,
            &TransferDecision {
                accepted: true,
                reason: None,
                pin_required: false,
            },
            MAX_HEADER_BYTES,
        )
        .await
        .unwrap();
        std::future::pending::<()>().await;
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let transfer = Arc::new(ActiveTransferState::new(
        "cancel-deadlock-test".to_string(),
        TransferDirection::Send,
        TransferPhase::Scanning,
        "StalledPeer".to_string(),
        "stalled_src".to_string(),
        big_payload.len() as u64,
        1,
    ));

    let mut sender_stream = TcpStream::connect(addr).await.unwrap();
    let t_clone = Arc::clone(&transfer);
    let send_handle = tokio::spawn(async move {
        send_one_folder_on_existing_state(
            &send_state,
            &t_clone,
            &mut sender_stream,
            &src_dir,
            "stalled_src",
            ConflictMode::Overwrite,
            None,
            None,
            false,
            false,
        )
        .await
    });

    // Wait until transfer reaches Active phase and saturates duplex + socket buffers
    for _ in 0..50 {
        let snap = transfer.snapshot().await;
        if matches!(snap.phase, TransferPhase::Active) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    transfer.cancel();

    let res = tokio::time::timeout(std::time::Duration::from_secs(2), send_handle)
        .await
        .expect("send_one_folder_on_existing_state must exit within 2s after cancel")
        .expect("Sender task should not panic");

    let err = res.expect_err("Cancelled transfer must return Err");
    assert!(
        err.to_lowercase().contains("cancel"),
        "Expected cancel error, got: {err}"
    );
}

#[test]
fn scan_folder_cancellable_sync_aborts_on_cancel() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("scan_cancel");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..20 {
        fs::write(dir.join(format!("f_{i}.txt")), b"abc").unwrap();
    }

    let transfer = ActiveTransferState::new(
        "scan-1".to_string(),
        TransferDirection::Send,
        TransferPhase::Scanning,
        "Peer".to_string(),
        "scan_cancel".to_string(),
        0,
        0,
    );
    transfer.cancel();

    let err = scan_folder_cancellable_sync(&dir, false, Some(&transfer))
        .expect_err("Pre-cancelled scan must abort immediately");
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
}

#[tokio::test]
async fn parallel_small_file_pool_320_files_and_large_binary_preserves_mtime() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("PoolBundle");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(src_dir.join("sub_a")).unwrap();
    fs::create_dir_all(src_dir.join("sub_b")).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    let fixed_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_120);
    let mut expected: Vec<(PathBuf, Vec<u8>)> = Vec::new();

    for i in 0..320usize {
        let sub = if i % 2 == 0 { "sub_a" } else { "sub_b" };
        let rel = PathBuf::from(sub).join(format!("small_{i:04}.txt"));
        let payload = vec![((i * 17) & 0xFF) as u8; (i % 7) * 512 + 17];
        let full = src_dir.join(&rel);
        fs::write(&full, &payload).unwrap();
        let f = OpenOptions::new().write(true).open(&full).unwrap();
        let _ = f.set_modified(fixed_mtime);
        expected.push((rel, payload));
    }

    let mut big = vec![0u8; 2_400_000];
    for (idx, b) in big.iter_mut().enumerate() {
        *b = ((idx.wrapping_mul(31) ^ (idx >> 5)) & 0xFF) as u8;
    }
    let big_rel = PathBuf::from("big_payload.bin");
    fs::write(src_dir.join(&big_rel), &big).unwrap();
    {
        let f = OpenOptions::new()
            .write(true)
            .open(src_dir.join(&big_rel))
            .unwrap();
        let _ = f.set_modified(fixed_mtime);
    }
    expected.push((big_rel, big));

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(true, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_clone = Arc::clone(&recv_state);
    tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        let _ = handle_incoming_tcp_connection(recv_clone, stream, remote).await;
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let res = send_folder_to_peer(
        send_state,
        addr,
        "PoolPeer".to_string(),
        src_dir.clone(),
        ConflictMode::Overwrite,
    )
    .await
    .expect("Parallel pool transfer should succeed");

    assert!(res.ok);
    assert_eq!(res.files_written, 321);

    let out_dir = dest_root.join("PoolBundle");
    for (rel, bytes) in &expected {
        let dst = out_dir.join(rel);
        assert!(dst.is_file(), "Missing file {dst:?}");
        assert_eq!(fs::read(&dst).unwrap(), *bytes);
        let mtime = fs::metadata(&dst)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(mtime, 1_700_000_120, "mtime should be preserved for {rel:?}");
    }
}

#[tokio::test]
async fn compressed_manifest_and_zero_file_resume_short_circuit() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("ManyFiles");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    // 150 files triggers manifest_compressed = true (>= 128 entries)
    for i in 0..150usize {
        fs::write(src_dir.join(format!("item_{i:03}.dat")), format!("data-{i}")).unwrap();
    }

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(true, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_clone = Arc::clone(&recv_state);
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, remote) = listener.accept().await.unwrap();
            let st = Arc::clone(&recv_clone);
            tokio::spawn(async move {
                let _ = handle_incoming_tcp_connection(st, stream, remote).await;
            });
        }
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let first = send_folder_to_peer(
        Arc::clone(&send_state),
        addr,
        "Peer".to_string(),
        src_dir.clone(),
        ConflictMode::SkipIdentical,
    )
    .await
    .unwrap();
    assert_eq!(first.files_written, 150);

    // Second run: 150 files already match -> 0 files written (short-circuit)
    let second = send_folder_to_peer(
        send_state,
        addr,
        "Peer".to_string(),
        src_dir,
        ConflictMode::SkipIdentical,
    )
    .await
    .unwrap();
    assert!(second.ok);
    assert_eq!(second.files_written, 0);
    assert_eq!(second.files_skipped, 150);

    srv.abort();
}

#[tokio::test]
async fn storage_atomic_config_queue_reload_and_nesting_merge() {
    let tmp = TempDir::new().unwrap();
    let storage_dir = tmp.path().join("appdata");
    let custom_recv = tmp.path().join("NestedFolder");
    fs::create_dir_all(&custom_recv).unwrap();

    let st1 = AppState::new(custom_recv.clone());
    st1.enable_zstd.store(true, Ordering::Relaxed);
    st1.verify_blake3.store(true, Ordering::Relaxed);
    st1.bandwidth_limit_mbps.store(45, Ordering::Relaxed);
    *st1.default_conflict_mode.write().await = ConflictMode::SyncNewer;
    *st1.auto_accept_mode.write().await = AutoAcceptMode::FavoritesOnly;
    *st1.pin_hash.write().await = Some(hash_pin("4242"));
    st1.favorites.write().await.push(FavoritePeer {
        hostname: "WORKSTATION-2".to_string(),
        label: Some("Desk".to_string()),
    });
    st1.send_queue.lock().await.push(QueuedFolderItem {
        id: "q-saved".to_string(),
        peer_id: "p-1".to_string(),
        peer_label: "Peer".to_string(),
        peer_ip: "169.254.1.2".to_string(),
        peer_port: 9092,
        folder_path: custom_recv.to_string_lossy().into_owned(),
        folder_name: "NestedFolder".to_string(),
        total_files: 1,
        total_bytes: 5,
        conflict_mode: ConflictMode::SkipIdentical,
        resume_token: "tok-saved".to_string(),
        pin: None,
        use_zstd: false,
        verify_blake3: false,
        added_at_unix_ms: 100,
    });

    save_config_to_dir(&st1, &storage_dir).await.unwrap();
    save_queue_to_dir(&st1, &storage_dir).await.unwrap();

    let st2 = AppState::new(tmp.path().join("initial"));
    load_persisted_state_from_dir(&st2, &storage_dir).await;

    assert_eq!(*st2.receive_dir.read().await, custom_recv);
    assert!(st2.enable_zstd.load(Ordering::Relaxed));
    assert!(st2.verify_blake3.load(Ordering::Relaxed));
    assert_eq!(st2.bandwidth_limit_mbps.load(Ordering::Relaxed), 45);
    assert_eq!(*st2.default_conflict_mode.read().await, ConflictMode::SyncNewer);
    assert_eq!(*st2.auto_accept_mode.read().await, AutoAcceptMode::FavoritesOnly);
    assert_eq!(st2.pin_hash.read().await.as_deref(), Some(hash_pin("4242").as_str()));
    assert_eq!(st2.favorites.read().await.len(), 1);
    assert_eq!(st2.send_queue.lock().await.len(), 1);
    assert!(
        st2.queue_paused.load(Ordering::Relaxed),
        "Restored unfinished queue must pause until resumed"
    );

    // Duplicate-nesting merge_into_receive_dir test
    let src_parent = tmp.path().join("src_parent");
    let src_nested = src_parent.join("NestedFolder");
    fs::create_dir_all(&src_nested).unwrap();
    fs::write(src_nested.join("inside.txt"), b"merged cleanly").unwrap();

    let recv_state = AppState::new(custom_recv.clone());
    recv_state.auto_accept.store(false, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_clone = Arc::clone(&recv_state);
    let accept_task = tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        handle_incoming_tcp_connection(recv_clone, stream, remote).await
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let send_task = tokio::spawn(async move {
        send_folder_to_peer(
            send_state,
            addr,
            "NestPeer".to_string(),
            src_nested,
            ConflictMode::Overwrite,
        )
        .await
    });

    let mut answered = false;
    for _ in 0..100 {
        let tid_opt = {
            let pending = recv_state.pending_incoming.lock().await;
            pending.keys().next().cloned()
        };
        if let Some(tid) = tid_opt {
            let entry = {
                let mut pending = recv_state.pending_incoming.lock().await;
                pending.remove(&tid).unwrap()
            };
            assert!(entry.info.nesting_warning, "Expected nesting_warning=true");
            let _ = entry.responder.send(IncomingDecision {
                accept: true,
                merge_into_receive_dir: true,
            });
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(answered);
    send_task.await.unwrap().unwrap();
    accept_task.await.unwrap().unwrap();

    assert_eq!(fs::read(custom_recv.join("inside.txt")).unwrap(), b"merged cleanly");
    assert!(!custom_recv.join("NestedFolder").exists());
}

#[tokio::test]
async fn sync_newer_mode_b_text_sharing_pin_gates_zstd_and_blake3() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("SyncFolder");
    let dest_root = tmp.path().join("dest");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dest_root).unwrap();

    // 1. SyncNewer check
    let older_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let newer_time = UNIX_EPOCH + Duration::from_secs(1_700_010_000);
    fs::write(src_dir.join("keep.txt"), b"AAAA").unwrap();
    OpenOptions::new()
        .write(true)
        .open(src_dir.join("keep.txt"))
        .unwrap()
        .set_modified(older_time)
        .unwrap();
    fs::write(src_dir.join("update.txt"), b"NEW2").unwrap();
    OpenOptions::new()
        .write(true)
        .open(src_dir.join("update.txt"))
        .unwrap()
        .set_modified(newer_time)
        .unwrap();

    let dest_sub = dest_root.join("SyncFolder");
    fs::create_dir_all(&dest_sub).unwrap();
    fs::write(dest_sub.join("keep.txt"), b"BBBB").unwrap();
    OpenOptions::new()
        .write(true)
        .open(dest_sub.join("keep.txt"))
        .unwrap()
        .set_modified(newer_time)
        .unwrap();
    fs::write(dest_sub.join("update.txt"), b"OLD1").unwrap();
    OpenOptions::new()
        .write(true)
        .open(dest_sub.join("update.txt"))
        .unwrap()
        .set_modified(older_time)
        .unwrap();

    let recv_state = AppState::new(dest_root.clone());
    recv_state.auto_accept.store(true, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_srv = Arc::clone(&recv_state);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, remote)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&recv_srv);
            tokio::spawn(async move {
                let _ = handle_incoming_tcp_connection(st, stream, remote).await;
            });
        }
    });

    let send_state = AppState::new(tmp.path().join("unused"));
    let sync_res = send_folder_to_peer(
        Arc::clone(&send_state),
        addr,
        "SyncPeer".to_string(),
        src_dir.clone(),
        ConflictMode::SyncNewer,
    )
    .await
    .unwrap();
    assert_eq!(sync_res.files_skipped, 1);
    assert_eq!(sync_res.files_written, 1);
    assert_eq!(fs::read(dest_sub.join("keep.txt")).unwrap(), b"BBBB");
    assert_eq!(fs::read(dest_sub.join("update.txt")).unwrap(), b"NEW2");

    // 2. Mode B PIN rejection & acceptance + Mode B Text sharing
    *recv_state.pin_hash.write().await = Some(hash_pin("9876"));
    let rejected = send_text_to_peer(
        None,
        addr,
        "SenderPC".to_string(),
        "https://example.com".to_string(),
        Some("0000".to_string()),
    )
    .await
    .expect_err("Wrong PIN must be rejected");
    assert!(rejected.contains("PIN_REQUIRED"));

    send_text_to_peer(
        None,
        addr,
        "SenderPC".to_string(),
        "https://example.com/wire".to_string(),
        Some("9876".to_string()),
    )
    .await
    .expect("Correct PIN text drop should succeed");

    let clips = recv_state.recent_clips.read().await.clone();
    assert_eq!(clips.len(), 1);
    assert!(clips[0].is_url);
    assert_eq!(clips[0].content, "https://example.com/wire");

    // 3. Mode B zstd + BLAKE3 end-to-end round-trip
    *recv_state.pin_hash.write().await = None;
    send_state.enable_zstd.store(true, Ordering::Relaxed);
    send_state.verify_blake3.store(true, Ordering::Relaxed);
    let zstd_res = send_folder_to_peer(
        Arc::clone(&send_state),
        addr,
        "ZstdPeer".to_string(),
        src_dir.clone(),
        ConflictMode::Overwrite,
    )
    .await
    .unwrap();
    assert!(zstd_res.ok);
    assert!(zstd_res.blake3_verified);

    // 4. BLAKE3 mismatch rejection test: sender tampers with frame checksum vs receiver hash
    let (manifest, path_map, _) =
        collect_manifest_sync(&src_dir, "SyncFolder", false, None).unwrap();
    let mut zstd_bytes = Vec::new();
    let (mut checksums, _) = write_folder_tar_from_manifest_sync(
        &src_dir,
        "SyncFolder",
        &mut zstd_bytes,
        &manifest,
        &path_map,
        None,
        None,
        true,
        true,
        true,
    )
    .unwrap();
    let b_out = tmp.path().join("blake_verify_out");
    let (_, receiver_cs) = extract_tar_stream_with_options_sync(
        io::Cursor::new(&zstd_bytes),
        &b_out,
        ConflictMode::Overwrite,
        None,
        true,
        true,
    )
    .unwrap();
    let rmap: HashMap<String, String> = receiver_cs
        .into_iter()
        .map(|c| (c.rel_path, c.blake3_hex))
        .collect();
    assert_eq!(rmap.get(&checksums[0].rel_path), Some(&checksums[0].blake3_hex));
    // Mutating expected hash detects corruption cleanly
    checksums[0].blake3_hex = "0".repeat(64);
    assert_ne!(rmap.get(&checksums[0].rel_path), Some(&checksums[0].blake3_hex));

    // 5. Mode A HttpOnly cookie PIN rejection (401) & cookie acceptance (200)
    *recv_state.pin_hash.write().await = Some(hash_pin("1357"));
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let mode_a_srv = tokio::spawn(async move {
        axum::serve(http_listener, build_mode_a_router(recv_state))
            .await
            .unwrap();
    });

    // Unauthenticated request -> 401
    let mut s_unauth = TcpStream::connect(http_addr).await.unwrap();
    s_unauth
        .write_all(b"GET /api/mode-a/shares HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp_unauth = Vec::new();
    s_unauth.read_to_end(&mut resp_unauth).await.unwrap();
    assert!(
        String::from_utf8_lossy(&resp_unauth).starts_with("HTTP/1.1 401"),
        "{}",
        String::from_utf8_lossy(&resp_unauth)
    );

    // Authenticate -> receives Set-Cookie: wd_session=...; HttpOnly
    let auth_body = br#"{"pin":"1357"}"#;
    let auth_req = format!(
        "POST /api/mode-a/auth HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        auth_body.len()
    );
    let mut s_auth = TcpStream::connect(http_addr).await.unwrap();
    s_auth.write_all(auth_req.as_bytes()).await.unwrap();
    s_auth.write_all(auth_body).await.unwrap();
    let mut resp_auth = Vec::new();
    s_auth.read_to_end(&mut resp_auth).await.unwrap();
    let resp_auth_str = String::from_utf8_lossy(&resp_auth);
    assert!(resp_auth_str.starts_with("HTTP/1.1 200 OK"), "{resp_auth_str}");
    assert!(resp_auth_str.to_lowercase().contains("httponly"));

    let cookie_val = resp_auth_str
        .lines()
        .find_map(|line| {
            let low = line.to_lowercase();
            if low.starts_with("set-cookie:") {
                line.split_once(':')?
                    .1
                    .trim()
                    .split(';')
                    .next()
                    .map(|s| s.to_string())
            } else {
                None
            }
        })
        .expect("Expected wd_session cookie");

    // Authenticated request with Cookie -> 200 OK
    let mut s_ok = TcpStream::connect(http_addr).await.unwrap();
    let ok_req = format!(
        "GET /api/mode-a/shares HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nConnection: close\r\n\r\n"
    );
    s_ok.write_all(ok_req.as_bytes()).await.unwrap();
    let mut resp_ok = Vec::new();
    s_ok.read_to_end(&mut resp_ok).await.unwrap();
    assert!(
        String::from_utf8_lossy(&resp_ok).starts_with("HTTP/1.1 200 OK"),
        "{}",
        String::from_utf8_lossy(&resp_ok)
    );

    mode_a_srv.abort();
    srv.abort();
}

#[tokio::test]
async fn short_code_and_qr_svg_endpoint() {
    assert_eq!(
        resolve_peer_address_input("#55.7", Some("169.254.10.2")).unwrap(),
        Ipv4Addr::new(169, 254, 55, 7)
    );
    assert_eq!(
        resolve_peer_address_input("#146", Some("192.168.18.20")).unwrap(),
        Ipv4Addr::new(192, 168, 18, 146)
    );

    let tmp = TempDir::new().unwrap();
    let state = AppState::new(tmp.path().to_path_buf());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, build_mode_a_router(state))
            .await
            .unwrap();
    });

    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"GET /api/mode-a/qr.svg?url=http%3A%2F%2F169.254.55.7%3A9090 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.unwrap();
    let resp = String::from_utf8_lossy(&raw);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.to_lowercase().contains("content-type: image/svg+xml"));
    assert!(resp.contains("<svg"), "QR response must include <svg>");

    srv.abort();
}

async fn http_get_raw(addr: std::net::SocketAddr, path: &str) -> (String, Vec<u8>) {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("Expected HTTP response headers");
    let headers = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let body = raw[sep + 4..].to_vec();
    (headers, body)
}

#[tokio::test]
async fn local_and_mode_a_routers_serve_bundled_woff2_fonts_and_qr_svg() {
    let tmp = TempDir::new().unwrap();
    let state = AppState::new(tmp.path().to_path_buf());

    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let local_srv = tokio::spawn(async move {
        axum::serve(local_listener, build_local_router(Arc::clone(&state)))
            .await
            .unwrap();
    });

    let state2 = AppState::new(tmp.path().join("mode_a"));
    let mode_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mode_a_addr = mode_a_listener.local_addr().unwrap();
    let mode_a_srv = tokio::spawn(async move {
        axum::serve(mode_a_listener, build_mode_a_router(state2))
            .await
            .unwrap();
    });

    for addr in [local_addr, mode_a_addr] {
        for font_path in ["/assets/figtree.woff2", "/assets/jetbrains-mono.woff2"] {
            let (hdrs, body) = http_get_raw(addr, font_path).await;
            assert!(hdrs.starts_with("HTTP/1.1 200 OK"), "{font_path}: {hdrs}");
            assert!(
                hdrs.to_lowercase().contains("content-type: font/woff2"),
                "{font_path}: {hdrs}"
            );
            assert!(body.len() > 10_000, "{font_path} unexpectedly small: {}", body.len());
            assert_eq!(&body[..4], b"wOF2", "{font_path} missing wOF2 magic bytes");
        }

        let (qr_hdrs, qr_body) =
            http_get_raw(addr, "/api/mode-a/qr.svg?url=http%3A%2F%2F169.254.55.7%3A9090").await;
        assert!(qr_hdrs.starts_with("HTTP/1.1 200 OK"), "{qr_hdrs}");
        assert!(qr_hdrs.to_lowercase().contains("content-type: image/svg+xml"));
        let svg = String::from_utf8_lossy(&qr_body);
        assert!(svg.contains("<svg"), "Missing <svg in QR response");
    }

    local_srv.abort();
    mode_a_srv.abort();
}

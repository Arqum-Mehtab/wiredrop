use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter as AsyncBufWriter};
use tokio::net::{TcpListener, TcpStream};
use wiredrop::protocol::{
    ActiveTransferState, AppState, ConflictMode, QueuedFolderItem, SharedFolder, TransferDecision,
    TransferDirection, TransferHeader, TransferPhase, TransferResult,
};
use wiredrop::transfer::{
    extract_tar_stream_sync, handle_incoming_tcp_connection, read_json_frame, run_queue_worker,
    sanitize_relative_path, scan_folder_sync, send_folder_to_peer,
    send_one_folder_on_existing_state, write_folder_tar_sync, write_json_frame,
};
use wiredrop::web::build_mode_a_router;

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
            let rx = st.shutdown_tx.subscribe();
            tokio::spawn(async move {
                let _ = handle_incoming_tcp_connection(st, stream, remote, rx).await;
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
        let rx = recv_state.shutdown_tx.subscribe();
        handle_incoming_tcp_connection(recv_state, stream, remote, rx).await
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
    };
    write_json_frame(&mut client, &header).await.unwrap();
    let decision: TransferDecision = read_json_frame(&mut client).await.unwrap();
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

    let result: TransferResult = read_json_frame(&mut tcp_read).await.unwrap();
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
        let rx = recv_state_clone.shutdown_tx.subscribe();
        let _ = handle_incoming_tcp_connection(recv_state_clone, stream, remote, rx).await;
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
            let _ = entry.responder.send(false);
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
        let rx = recv_clone.shutdown_tx.subscribe();
        handle_incoming_tcp_connection(recv_clone, stream, remote, rx).await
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
        let rx = recv_clone.shutdown_tx.subscribe();
        handle_incoming_tcp_connection(recv_clone, stream, remote, rx).await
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
            let _ = entry.responder.send(true);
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
        let rx = recv_clone.shutdown_tx.subscribe();
        let _ = handle_incoming_tcp_connection(recv_clone, stream, remote, rx).await;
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
        let _hdr: TransferHeader = read_json_frame(&mut sock).await.unwrap();
        write_json_frame(
            &mut sock,
            &TransferDecision {
                accepted: true,
                reason: None,
            },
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

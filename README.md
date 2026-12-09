# WireDrop

Portable direct-Ethernet folder transfer utility for Windows 10/11 written in Rust. Transfers large folders (50+ GB, 15,000+ files) directly between two PCs over an Ethernet cable (`169.254.x.x`), bypassing Windows SMB/File Sharing with no installer or runtime dependencies.

## Features

* **Direct Wire Mode (PC-to-PC):** Automatic peer discovery over UDP (`9091`) and buffered uncompressed `tar` streaming over persistent TCP (`9092`) with multi-folder queuing and `Skip identical size` resume support.
* **Browser Link Mode (Single-PC Host):** Share folders over HTTP (`9090`) so a second PC with zero software installed can download `.tar` streams or drag-and-drop folders in any browser.
* **Windows Ethernet Priority & One-Click Firewall Fix:** Prioritizes `169.254.x.x` link-local Ethernet adapters regardless of adapter name and provides an optional elevated fix for Windows Firewall rules (`9090`, `9091`, `9092`) and Private network profile.
* **Single Portable Binary:** Self-contained executable (`wiredrop.exe`, ~2.2 MB) with an embedded dark-mode desktop UI.

## Quick Start

1. Download `wiredrop.exe` from the **Releases** page (or build from source below).
2. Connect both PCs with an Ethernet cable and launch `wiredrop.exe`.
3. If the sidebar network pill shows amber, click it (or open **Settings -> Fix Firewall**) once to allow WireDrop through Windows Firewall.
4. Use **Drop** (when `wiredrop.exe` runs on both PCs) or **Browser Link** (when only one PC runs `wiredrop.exe`).

## Build & Test from Source

```powershell
cargo test
cargo build --release
```

The release executable is written to `target\release\wiredrop.exe`.

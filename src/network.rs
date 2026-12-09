use crate::protocol::{
    AppState, DiscoveryBeacon, NetworkInterfaceInfo, NetworkStatus, PeerInfo,
    DISCOVERY_INTERVAL_SECS, PEER_TIMEOUT_SECS, now_unix_ms,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct RawInterfaceCandidate {
    pub name: String,
    pub description: String,
    pub ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub broadcast: Option<Ipv4Addr>,
    pub net_type: Option<String>,
    pub media: Option<String>,
    pub is_virtual_meta: Option<bool>,
}

fn is_wifi_hint(name_or_desc_lower: &str) -> bool {
    name_or_desc_lower.contains("wi-fi")
        || name_or_desc_lower.contains("wifi")
        || name_or_desc_lower.contains("wlan")
        || name_or_desc_lower.contains("wireless")
        || name_or_desc_lower.contains("802.11")
}

fn is_virtual_hint(name_or_desc_lower: &str) -> bool {
    name_or_desc_lower.contains("vethernet")
        || name_or_desc_lower.contains("wsl")
        || name_or_desc_lower.contains("hyper-v")
        || name_or_desc_lower.contains("virtual")
        || name_or_desc_lower.contains("vmware")
        || name_or_desc_lower.contains("vbox")
        || name_or_desc_lower.contains("tailscale")
        || name_or_desc_lower.contains("zerotier")
        || name_or_desc_lower.contains("wireguard")
        || name_or_desc_lower.contains("nordlynx")
        || name_or_desc_lower.contains("npcap")
        || name_or_desc_lower.contains("km-test")
        || name_or_desc_lower.contains("tunnel")
        || name_or_desc_lower.contains("loopback")
        || name_or_desc_lower.contains("bluetooth")
}

pub fn compute_broadcast(ip: Ipv4Addr, netmask: Ipv4Addr) -> Ipv4Addr {
    let ip_u32 = u32::from(ip);
    let mask_u32 = u32::from(netmask);
    Ipv4Addr::from(ip_u32 | !mask_u32)
}

pub fn is_apipa_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 169 && octets[1] == 254
}

pub fn is_private_rfc1918(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

/// Classify and strictly prioritize non-loopback IPv4 interfaces:
/// Priority 1: Any `169.254.0.0/16` IPv4 interface ("Direct Ethernet"), regardless of adapter name.
/// Priority 2: Physical wired Ethernet with RFC1918 private LAN IP ("LAN").
/// Priority 2b: Other non-Wi-Fi, non-virtual wired adapter ("LAN").
/// Priority 3: Wi-Fi adapter ("Wi-Fi").
/// Priority 4: Virtual adapters ("Virtual").
pub fn classify_and_prioritize_interfaces(
    candidates: Vec<RawInterfaceCandidate>,
) -> Vec<NetworkInterfaceInfo> {
    let mut by_ip: HashMap<Ipv4Addr, RawInterfaceCandidate> = HashMap::new();
    for cand in candidates {
        if cand.ip.is_loopback() || cand.ip.is_unspecified() {
            continue;
        }
        // Prefer candidate with richer Windows adapter metadata
        match by_ip.get(&cand.ip) {
            Some(existing) if existing.net_type.is_some() && cand.net_type.is_none() => {}
            _ => {
                by_ip.insert(cand.ip, cand);
            }
        }
    }

    let mut list = Vec::with_capacity(by_ip.len());
    for (_, cand) in by_ip {
        let is_apipa = is_apipa_ipv4(cand.ip);
        let broadcast = cand.broadcast.unwrap_or_else(|| {
            if is_apipa && cand.netmask == Ipv4Addr::UNSPECIFIED {
                Ipv4Addr::new(169, 254, 255, 255)
            } else {
                compute_broadcast(cand.ip, cand.netmask)
            }
        });

        let (interface_type, is_ethernet, is_wifi, is_virtual) = if is_apipa {
            // Detect 169.254.x.x purely by IPv4 address first, never by adapter name!
            ("Direct Ethernet".to_string(), true, false, false)
        } else {
            let combined_lower = format!(
                "{} {}",
                cand.name.to_lowercase(),
                cand.description.to_lowercase()
            );
            let net_type_lower = cand.net_type.as_deref().unwrap_or("").to_lowercase();
            let media_lower = cand.media.as_deref().unwrap_or("").to_lowercase();

            let is_wifi = net_type_lower.contains("wireless")
                || net_type_lower.contains("80211")
                || media_lower.contains("802.11")
                || is_wifi_hint(&combined_lower);

            let is_virtual = match cand.is_virtual_meta {
                Some(true) => true,
                Some(false) => is_virtual_hint(&combined_lower),
                None => is_virtual_hint(&combined_lower),
            };

            let meta_wired = !is_wifi
                && !is_virtual
                && (net_type_lower == "ethernet"
                    || media_lower.contains("802.3")
                    || cand.is_virtual_meta == Some(false));

            let is_ethernet = meta_wired || (!is_wifi && !is_virtual);

            let label = if is_virtual {
                "Virtual"
            } else if is_wifi {
                "Wi-Fi"
            } else {
                "LAN"
            };
            (label.to_string(), is_ethernet, is_wifi, is_virtual)
        };

        list.push(NetworkInterfaceInfo {
            name: cand.name,
            description: cand.description,
            ip: cand.ip.to_string(),
            netmask: cand.netmask.to_string(),
            broadcast: broadcast.to_string(),
            interface_type,
            is_apipa,
            is_ethernet,
            is_wifi,
            is_virtual,
        });
    }

    sort_interfaces(&mut list);
    list
}

pub fn sort_interfaces(list: &mut Vec<NetworkInterfaceInfo>) {
    list.sort_by_key(|info| {
        let ip_parsed = info.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
        let tier = if info.is_apipa {
            0
        } else if info.is_ethernet && !info.is_wifi && !info.is_virtual && is_private_rfc1918(ip_parsed) {
            1
        } else if info.is_ethernet && !info.is_wifi && !info.is_virtual {
            2
        } else if info.is_wifi && !info.is_virtual {
            3
        } else {
            4
        };
        (tier, info.name.clone(), info.ip.clone())
    });
}

#[cfg(windows)]
#[derive(Deserialize)]
struct WinNetIfaceJson {
    name: String,
    description: Option<String>,
    ip: String,
    netmask: String,
    net_type: Option<String>,
    media: Option<String>,
    #[serde(rename = "virtual")]
    is_virtual: Option<bool>,
    dad: Option<String>,
}

#[cfg(windows)]
fn enumerate_windows_net_candidates() -> Vec<RawInterfaceCandidate> {
    let script = r#"$adapters = @{};
Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $adapters[[int]$_.InterfaceIndex] = $_ };
$items = @(
  [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object {
    if ($_.NetworkInterfaceType -eq 'Loopback' -or $_.OperationalStatus -ne 'Up') { return }
    $ipProps = $_.GetIPProperties()
    $idx = $null; try { $idx = $ipProps.GetIPv4Properties().Index } catch {}
    $na = if ($idx -ne $null -and $adapters.ContainsKey([int]$idx)) { $adapters[[int]$idx] } else { $null }
    $isVirtual = if ($na) { [bool]$na.Virtual } else { $false }
    $media = if ($na) { "$($na.MediaType)|$($na.PhysicalMediaType)" } else { "$($_.NetworkInterfaceType)" }
    foreach ($u in $ipProps.UnicastAddresses) {
      if ($u.Address.AddressFamily -ne 'InterNetwork') { continue }
      $ip = $u.Address.ToString()
      if ($ip.StartsWith('127.')) { continue }
      [PSCustomObject]@{
        name = $_.Name
        description = $_.Description
        ip = $ip
        netmask = $u.IPv4Mask.ToString()
        net_type = "$($_.NetworkInterfaceType)"
        media = $media
        virtual = $isVirtual
        dad = "$($u.DuplicateAddressDetectionState)"
      }
    }
  }
);
ConvertTo-Json -InputObject $items -Compress"#;

    let Ok(json_str) = run_hidden_powershell(script) else {
        return Vec::new();
    };
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Vec::new();
    }

    let parsed: Vec<WinNetIfaceJson> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<WinNetIfaceJson>(trimmed)
            .map(|one| vec![one])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut out = Vec::with_capacity(parsed.len());
    for item in parsed {
        if let Some(ref dad) = item.dad {
            if !dad.eq_ignore_ascii_case("Preferred") {
                continue;
            }
        }
        let Ok(ip) = item.ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let netmask = item
            .netmask
            .parse::<Ipv4Addr>()
            .unwrap_or_else(|_| {
                if is_apipa_ipv4(ip) {
                    Ipv4Addr::new(255, 255, 0, 0)
                } else {
                    Ipv4Addr::new(255, 255, 255, 0)
                }
            });
        out.push(RawInterfaceCandidate {
            name: item.name,
            description: item.description.unwrap_or_default(),
            ip,
            netmask,
            broadcast: Some(compute_broadcast(ip, netmask)),
            net_type: item.net_type,
            media: item.media,
            is_virtual_meta: item.is_virtual,
        });
    }
    out
}

pub fn enumerate_ipv4_interfaces_with_metadata(include_os_meta: bool) -> Vec<NetworkInterfaceInfo> {
    let mut candidates = Vec::new();

    #[cfg(windows)]
    if include_os_meta {
        candidates.extend(enumerate_windows_net_candidates());
    }

    #[cfg(not(windows))]
    let _ = include_os_meta;

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if v4.ip.is_loopback() {
                    continue;
                }
                candidates.push(RawInterfaceCandidate {
                    name: iface.name,
                    description: String::new(),
                    ip: v4.ip,
                    netmask: v4.netmask,
                    broadcast: v4.broadcast,
                    net_type: None,
                    media: None,
                    is_virtual_meta: None,
                });
            }
        }
    }

    classify_and_prioritize_interfaces(candidates)
}

pub fn enumerate_ipv4_interfaces() -> Vec<NetworkInterfaceInfo> {
    enumerate_ipv4_interfaces_with_metadata(false)
}

#[cfg(windows)]
fn run_hidden_powershell(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke PowerShell: {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("PowerShell exited with {}", output.status)
        } else {
            stderr
        })
    }
}

#[cfg(windows)]
fn check_windows_profile_and_firewall(selected_iface: Option<&str>) -> (Option<bool>, Option<bool>) {
    let iface_escaped = selected_iface.unwrap_or("").replace('\'', "''");
    let script = format!(
        r#"$iface = '{iface_escaped}';
$profiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceAlias -like 'Ethernet*' -or ($iface -ne '' -and $_.InterfaceAlias -eq $iface) }};
$priv = if (-not $profiles) {{ 'NONE' }} elseif (@($profiles | Where-Object {{ $_.NetworkCategory -ne 'Private' }}).Count -eq 0) {{ 'TRUE' }} else {{ 'FALSE' }};
$r1 = Get-NetFirewallRule -DisplayName 'WireDrop TCP 9090,9092' -ErrorAction SilentlyContinue | Where-Object {{ $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }};
$r2 = Get-NetFirewallRule -DisplayName 'WireDrop UDP 9091' -ErrorAction SilentlyContinue | Where-Object {{ $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }};
$fw = if ($r1 -and $r2) {{ 'TRUE' }} else {{ 'FALSE' }};
Write-Output "$priv|$fw""#
    );

    match run_hidden_powershell(&script) {
        Ok(out) => {
            let mut parts = out.split('|');
            let priv_flag = match parts.next().unwrap_or("").trim() {
                "TRUE" => Some(true),
                "FALSE" => Some(false),
                _ => None,
            };
            let fw_flag = match parts.next().unwrap_or("").trim() {
                "TRUE" => Some(true),
                "FALSE" => Some(false),
                _ => None,
            };
            (priv_flag, fw_flag)
        }
        Err(_) => (None, None),
    }
}

#[cfg(not(windows))]
fn check_windows_profile_and_firewall(_selected_iface: Option<&str>) -> (Option<bool>, Option<bool>) {
    (Some(true), Some(true))
}

#[cfg(windows)]
pub async fn trigger_windows_autofix(state: &Arc<AppState>) -> Result<NetworkStatus, String> {
    let selected_iface = {
        let st = state.network_status.read().await;
        st.selected_interface.clone()
    };

    tokio::task::spawn_blocking(move || {
        use std::os::windows::process::CommandExt;

        let iface_clause = match selected_iface {
            Some(ref name) if !name.is_empty() => {
                let escaped = name.replace('\'', "''");
                format!(r#"$_.InterfaceAlias -like "Ethernet*" -or $_.InterfaceAlias -eq '{escaped}'"#)
            }
            _ => r#"$_.InterfaceAlias -like "Ethernet*""#.to_string(),
        };

        let inner_cmd = format!(
            r#"Get-NetConnectionProfile | Where-Object {{ {iface_clause} }} | Set-NetConnectionProfile -NetworkCategory Private; if (-not (Get-NetFirewallRule -DisplayName 'WireDrop TCP 9090,9092' -ErrorAction SilentlyContinue)) {{ New-NetFirewallRule -DisplayName 'WireDrop TCP 9090,9092' -Direction Inbound -Protocol TCP -LocalPort 9090,9092 -Action Allow -Profile Any | Out-Null }} else {{ Set-NetFirewallRule -DisplayName 'WireDrop TCP 9090,9092' -Enabled True -Action Allow -Profile Any | Out-Null }}; if (-not (Get-NetFirewallRule -DisplayName 'WireDrop UDP 9091' -ErrorAction SilentlyContinue)) {{ New-NetFirewallRule -DisplayName 'WireDrop UDP 9091' -Direction Inbound -Protocol UDP -LocalPort 9091 -Action Allow -Profile Any | Out-Null }} else {{ Set-NetFirewallRule -DisplayName 'WireDrop UDP 9091' -Enabled True -Action Allow -Profile Any | Out-Null }}"#
        );

        let encoded_inner = inner_cmd.replace('\'', "''");
        let launcher = format!(
            "Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command','{encoded_inner}'"
        );

        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &launcher,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to launch UAC prompt: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "UAC elevation was canceled or failed".to_string()
            } else {
                stderr
            });
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| format!("Auto-fix task error: {e}"))??;

    Ok(refresh_network_status(state, true).await)
}

#[cfg(not(windows))]
pub async fn trigger_windows_autofix(state: &Arc<AppState>) -> Result<NetworkStatus, String> {
    Ok(refresh_network_status(state, true).await)
}

pub async fn refresh_network_status(state: &Arc<AppState>, check_fw: bool) -> NetworkStatus {
    let interfaces = if check_fw {
        tokio::task::spawn_blocking(|| enumerate_ipv4_interfaces_with_metadata(true))
            .await
            .unwrap_or_else(|_| enumerate_ipv4_interfaces())
    } else {
        let prev = state.network_status.read().await;
        if !prev.interfaces.is_empty() {
            let fresh = enumerate_ipv4_interfaces();
            let mut merged = prev.interfaces.clone();
            for item in fresh {
                if !merged.iter().any(|m| m.ip == item.ip) {
                    merged.push(item);
                }
            }
            sort_interfaces(&mut merged);
            merged
        } else {
            enumerate_ipv4_interfaces()
        }
    };

    let preferred_ip = state.preferred_interface_ip.read().await.clone();
    let best = if let Some(ref pref) = preferred_ip {
        interfaces
            .iter()
            .find(|i| i.ip == *pref)
            .cloned()
            .or_else(|| interfaces.first().cloned())
    } else {
        interfaces.first().cloned()
    };

    let has_wired_or_apipa = interfaces
        .iter()
        .any(|i| i.is_apipa || (i.is_ethernet && !i.is_virtual));
    let wifi_only = !interfaces.is_empty()
        && !has_wired_or_apipa
        && best.as_ref().map(|b| b.is_wifi).unwrap_or(false);

    let selected_ip = best.as_ref().map(|i| i.ip.clone());
    let selected_interface = best.as_ref().map(|i| i.name.clone());
    let is_apipa = best.as_ref().map(|i| i.is_apipa).unwrap_or(false);

    let (eth_private, fw_present) = if check_fw {
        let iface_clone = selected_interface.clone();
        tokio::task::spawn_blocking(move || {
            check_windows_profile_and_firewall(iface_clone.as_deref())
        })
        .await
        .unwrap_or((None, None))
    } else {
        let prev = state.network_status.read().await;
        (prev.ethernet_profile_private, prev.firewall_rules_present)
    };

    let bind_all = state.bind_all_mode_a.load(Ordering::Relaxed);
    let mode_a_bind_ip = if bind_all {
        "0.0.0.0".to_string()
    } else if let Some(ref ip) = selected_ip {
        if is_apipa {
            ip.clone()
        } else {
            "0.0.0.0".to_string()
        }
    } else {
        "0.0.0.0".to_string()
    };

    let mode_a_url = selected_ip
        .as_ref()
        .map(|ip| format!("http://{ip}:{}", state.mode_a_port));

    let (ready, status_level, status_label) = if interfaces.is_empty() {
        (
            false,
            "red".to_string(),
            "No Network — Plug Ethernet".to_string(),
        )
    } else if wifi_only {
        let ip_str = selected_ip.as_deref().unwrap_or("Wi-Fi");
        (
            false,
            "amber".to_string(),
            format!("Wi-Fi Only • {ip_str}"),
        )
    } else if is_apipa {
        let ip_str = selected_ip.as_deref().unwrap_or("169.254.x.x");
        match (eth_private, fw_present) {
            (Some(true), Some(true)) => (
                true,
                "green".to_string(),
                format!("Wired • {ip_str}"),
            ),
            (Some(false), _) | (_, Some(false)) => (
                false,
                "amber".to_string(),
                format!("Fix • {ip_str}"),
            ),
            _ => (
                true,
                "green".to_string(),
                format!("Wired • {ip_str}"),
            ),
        }
    } else {
        let ip_str = selected_ip.as_deref().unwrap_or("LAN");
        let prefix = if best.as_ref().map(|b| b.is_wifi).unwrap_or(false) {
            "Wi-Fi"
        } else {
            "Wired LAN"
        };
        match (eth_private, fw_present) {
            (Some(true), Some(true)) => (true, "green".to_string(), format!("{prefix} • {ip_str}")),
            (Some(false), _) | (_, Some(false)) => (
                false,
                "amber".to_string(),
                format!("Fix Firewall • {ip_str}"),
            ),
            _ => (true, "green".to_string(), format!("{prefix} • {ip_str}")),
        }
    };

    let status = NetworkStatus {
        selected_ip,
        selected_interface,
        preferred_ip,
        mode_a_bind_ip: mode_a_bind_ip.clone(),
        mode_a_url,
        is_apipa,
        wifi_only,
        ethernet_profile_private: eth_private,
        firewall_rules_present: fw_present,
        ready,
        status_level,
        status_label,
        interfaces,
    };

    {
        let mut guard = state.network_status.write().await;
        *guard = status.clone();
    }

    if *state.mode_a_rebind_tx.borrow() != mode_a_bind_ip {
        let _ = state.mode_a_rebind_tx.send(mode_a_bind_ip);
    }

    status
}

async fn send_discovery_beacons(state: &Arc<AppState>) {
    let status = state.network_status.read().await.clone();
    let Some(ref primary_ip) = status.selected_ip else {
        return;
    };
    let primary_iface = status
        .selected_interface
        .clone()
        .unwrap_or_else(|| "Direct Wire".to_string());

    let beacon = DiscoveryBeacon {
        instance_id: state.instance_id.clone(),
        hostname: state.hostname.clone(),
        ip: primary_ip.clone(),
        tcp_port: state.mode_b_port,
        http_port: state.mode_a_port,
        interface_name: primary_iface,
        is_apipa: status.is_apipa,
        auto_accept: state.auto_accept.load(Ordering::Relaxed),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };

    let Ok(payload) = serde_json::to_vec(&beacon) else {
        return;
    };

    let mut targets: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
    for iface in &status.interfaces {
        if iface.is_virtual && !iface.is_apipa {
            continue;
        }
        if let (Ok(ip), Ok(bcast)) = (
            iface.ip.parse::<Ipv4Addr>(),
            iface.broadcast.parse::<Ipv4Addr>(),
        ) {
            targets.push((ip, bcast));
            if iface.is_apipa {
                let apipa_bcast = Ipv4Addr::new(169, 254, 255, 255);
                if bcast != apipa_bcast {
                    targets.push((ip, apipa_bcast));
                }
            }
        }
    }

    for (src_ip, bcast_ip) in targets {
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(src_ip, 0));
        let dest_addr = SocketAddr::V4(SocketAddrV4::new(bcast_ip, state.discovery_port));
        if let Ok(sock) = UdpSocket::bind(bind_addr).await {
            let _ = sock.set_broadcast(true);
            let _ = sock.send_to(&payload, dest_addr).await;
        }
    }
}

pub async fn run_discovery_service(state: Arc<AppState>, mut shutdown_rx: watch::Receiver<bool>) {
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, state.discovery_port));
    let recv_socket = match UdpSocket::bind(bind_addr).await {
        Ok(sock) => {
            let _ = sock.set_broadcast(true);
            Some(sock)
        }
        Err(_) => None,
    };

    let mut last_full_check: Option<Instant> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(DISCOVERY_INTERVAL_SECS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut recv_buf = [0u8; 4096];

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                let should_check_full = last_full_check
                    .map(|t| t.elapsed() >= Duration::from_secs(6))
                    .unwrap_or(true);
                if should_check_full {
                    last_full_check = Some(Instant::now());
                }
                refresh_network_status(&state, should_check_full).await;
                send_discovery_beacons(&state).await;

                let now = now_unix_ms();
                let mut peers = state.peers.write().await;
                peers.retain(|_, p| {
                    p.manual || now.saturating_sub(p.last_seen_unix_ms) <= PEER_TIMEOUT_SECS * 1000
                });
            }
            res = async {
                match recv_socket {
                    Some(ref sock) => sock.recv_from(&mut recv_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((len, src_addr)) = res {
                    if let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(&recv_buf[..len]) {
                        if beacon.instance_id == state.instance_id {
                            continue;
                        }
                        let peer_ip = if beacon.ip.is_empty() {
                            src_addr.ip().to_string()
                        } else {
                            beacon.ip
                        };
                        let peer = PeerInfo {
                            instance_id: beacon.instance_id.clone(),
                            hostname: beacon.hostname,
                            ip: peer_ip,
                            tcp_port: beacon.tcp_port,
                            http_port: beacon.http_port,
                            interface_name: beacon.interface_name,
                            is_apipa: beacon.is_apipa,
                            auto_accept: beacon.auto_accept,
                            manual: false,
                            last_seen_unix_ms: now_unix_ms(),
                        };
                        let mut peers = state.peers.write().await;
                        peers.insert(beacon.instance_id, peer);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_guid_apipa_as_priority_1_direct_ethernet_over_wifi() {
        let candidates = vec![
            RawInterfaceCandidate {
                name: "Wi-Fi".to_string(),
                description: "Intel(R) Wi-Fi 6 AX203".to_string(),
                ip: Ipv4Addr::new(192, 168, 18, 146),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                broadcast: Some(Ipv4Addr::new(192, 168, 18, 255)),
                net_type: Some("Wireless80211".to_string()),
                media: Some("Native 802.11".to_string()),
                is_virtual_meta: Some(false),
            },
            RawInterfaceCandidate {
                name: "{GUID-1234}".to_string(),
                description: "Opaque Adapter Name".to_string(),
                ip: Ipv4Addr::new(169, 254, 55, 7),
                netmask: Ipv4Addr::new(255, 255, 0, 0),
                broadcast: Some(Ipv4Addr::new(169, 254, 255, 255)),
                net_type: None,
                media: None,
                is_virtual_meta: None,
            },
        ];

        let sorted = classify_and_prioritize_interfaces(candidates);
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0].name, "{GUID-1234}");
        assert_eq!(sorted[0].ip, "169.254.55.7");
        assert_eq!(sorted[0].interface_type, "Direct Ethernet");
        assert!(sorted[0].is_apipa);
        assert!(sorted[0].is_ethernet);

        assert_eq!(sorted[1].name, "Wi-Fi");
        assert_eq!(sorted[1].ip, "192.168.18.146");
        assert_eq!(sorted[1].interface_type, "Wi-Fi");
        assert!(sorted[1].is_wifi);
    }

    #[test]
    fn classifies_physical_lan_ethernet_ahead_of_wifi() {
        let candidates = vec![
            RawInterfaceCandidate {
                name: "Wi-Fi".to_string(),
                description: "Wireless".to_string(),
                ip: Ipv4Addr::new(192, 168, 1, 50),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                broadcast: None,
                net_type: Some("Wireless80211".to_string()),
                media: None,
                is_virtual_meta: Some(false),
            },
            RawInterfaceCandidate {
                name: "{ADAPTER-LOCALIZED}".to_string(),
                description: "Realtek PCIe GbE".to_string(),
                ip: Ipv4Addr::new(10, 0, 0, 25),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                broadcast: None,
                net_type: Some("Ethernet".to_string()),
                media: Some("802.3".to_string()),
                is_virtual_meta: Some(false),
            },
        ];

        let sorted = classify_and_prioritize_interfaces(candidates);
        assert_eq!(sorted[0].ip, "10.0.0.25");
        assert_eq!(sorted[0].interface_type, "LAN");
        assert!(sorted[0].is_ethernet);
        assert_eq!(sorted[1].interface_type, "Wi-Fi");
    }
}

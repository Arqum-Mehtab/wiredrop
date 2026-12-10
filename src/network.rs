use crate::protocol::{
    AppState, CachedAdapterMeta, DiscoveryBeacon, NetworkInterfaceInfo, NetworkStatus, PeerInfo,
    DISCOVERY_INTERVAL_SECS, PEER_TIMEOUT_SECS, now_unix_ms, now_unix_secs,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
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
    pub link_speed_label: Option<String>,
    pub link_speed_bps: Option<u64>,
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

pub fn compute_short_code(ip: &str) -> Option<String> {
    let parsed: Ipv4Addr = ip.parse().ok()?;
    let o = parsed.octets();
    if is_apipa_ipv4(parsed) {
        Some(format!("#{}.{}", o[2], o[3]))
    } else {
        Some(format!("#{}", o[3]))
    }
}

/// Resolve a full IPv4 (`169.254.55.7`), `#a.b` (`/16` APIPA short code), or `#b` (`/24` short code)
/// into an IPv4 address.
pub fn resolve_peer_address_input(
    raw: &str,
    local_selected_ip: Option<&str>,
) -> Result<Ipv4Addr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a valid IPv4 address or #code".to_string());
    }
    if let Some(code) = trimmed.strip_prefix('#') {
        let parts: Vec<&str> = code.split('.').collect();
        match parts.as_slice() {
            [a_str, b_str] => {
                let a: u8 = a_str
                    .trim()
                    .parse()
                    .map_err(|_| "Invalid #a.b code".to_string())?;
                let b: u8 = b_str
                    .trim()
                    .parse()
                    .map_err(|_| "Invalid #a.b code".to_string())?;
                return Ok(Ipv4Addr::new(169, 254, a, b));
            }
            [b_str] => {
                let b: u8 = b_str
                    .trim()
                    .parse()
                    .map_err(|_| "Invalid #b code".to_string())?;
                if let Some(local_ip) = local_selected_ip.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
                    let o = local_ip.octets();
                    return Ok(Ipv4Addr::new(o[0], o[1], o[2], b));
                }
                return Ok(Ipv4Addr::new(169, 254, 0, b));
            }
            _ => return Err("Use #a.b (169.254.a.b) or #b (same subnet)".to_string()),
        }
    }
    trimmed
        .parse::<Ipv4Addr>()
        .map_err(|_| "Enter a valid IPv4 address or #code".to_string())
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
            link_speed_label: cand.link_speed_label,
            link_speed_bps: cand.link_speed_bps,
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
    link_speed_label: Option<String>,
    link_speed_bps: Option<u64>,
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
    $linkLabel = if ($na -and $na.LinkSpeed) { "$($na.LinkSpeed)" } else { $null }
    $linkBps = if ($na -and $na.ReceiveLinkSpeed) { [int64]$na.ReceiveLinkSpeed } else { 0 }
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
        link_speed_label = $linkLabel
        link_speed_bps = $linkBps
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
        let bps = item.link_speed_bps.filter(|&b| b > 0);
        out.push(RawInterfaceCandidate {
            name: item.name,
            description: item.description.unwrap_or_default(),
            ip,
            netmask,
            broadcast: Some(compute_broadcast(ip, netmask)),
            net_type: item.net_type,
            media: item.media,
            is_virtual_meta: item.is_virtual,
            link_speed_label: item.link_speed_label,
            link_speed_bps: bps,
        });
    }
    out
}

pub fn enumerate_if_addrs_only() -> Vec<RawInterfaceCandidate> {
    let mut candidates = Vec::new();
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
                    link_speed_label: None,
                    link_speed_bps: None,
                });
            }
        }
    }
    candidates
}

pub fn enumerate_ipv4_interfaces_with_metadata(include_os_meta: bool) -> Vec<NetworkInterfaceInfo> {
    let mut candidates = Vec::new();

    #[cfg(windows)]
    if include_os_meta {
        candidates.extend(enumerate_windows_net_candidates());
    }

    #[cfg(not(windows))]
    let _ = include_os_meta;

    candidates.extend(enumerate_if_addrs_only());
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

pub fn encode_utf16le_base64(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(input.len() * 2);
    for unit in input.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Deduplicate discovered peers by normalized `hostname.to_uppercase()`, dropping self-beacons
/// and preferring `is_apipa == true` (`169.254.x.x`) over non-APIPA addresses.
pub fn upsert_discovered_peer(
    peers: &mut HashMap<String, PeerInfo>,
    local_hostname: &str,
    beacon: DiscoveryBeacon,
    src_ip: Option<IpAddr>,
    now_ms: u64,
) {
    let beacon_host = beacon.hostname.trim();
    if !local_hostname.trim().is_empty() && beacon_host.eq_ignore_ascii_case(local_hostname.trim()) {
        return;
    }

    let peer_ip = if beacon.ip.trim().is_empty() {
        src_ip.map(|ip| ip.to_string()).unwrap_or_default()
    } else {
        beacon.ip.trim().to_string()
    };
    if peer_ip.is_empty() {
        return;
    }

    let is_apipa = beacon.is_apipa
        || peer_ip
            .parse::<Ipv4Addr>()
            .map(is_apipa_ipv4)
            .unwrap_or(false);

    let key = if beacon_host.is_empty() {
        peer_ip.to_uppercase()
    } else {
        beacon_host.to_uppercase()
    };

    if let Some(existing) = peers.get(&key) {
        let not_expired =
            now_ms.saturating_sub(existing.last_seen_unix_ms) <= PEER_TIMEOUT_SECS * 1000;
        if not_expired && existing.is_apipa && !is_apipa {
            return;
        }
    }

    let display_host = if beacon_host.is_empty() {
        peer_ip.clone()
    } else {
        beacon_host.to_string()
    };

    peers.insert(
        key.clone(),
        PeerInfo {
            instance_id: key,
            hostname: display_host,
            ip: peer_ip,
            tcp_port: beacon.tcp_port,
            http_port: beacon.http_port,
            interface_name: beacon.interface_name,
            is_apipa,
            auto_accept: beacon.auto_accept,
            manual: false,
            last_seen_unix_ms: now_ms,
            link_speed_label: beacon.link_speed_label,
            link_speed_bps: beacon.link_speed_bps,
            pin_enabled: beacon.pin_enabled,
            is_favorite: false,
        },
    );
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AutofixMarker {
    last_attempt_unix_secs: u64,
    consecutive_failures: u32,
}

pub fn autofix_marker_path() -> PathBuf {
    std::env::temp_dir().join("wiredrop-autofix-state.json")
}

#[cfg(windows)]
pub async fn trigger_windows_autofix(state: &Arc<AppState>) -> Result<NetworkStatus, String> {
    let selected_iface = {
        let st = state.network_status.read().await;
        st.selected_interface.clone()
    };

    let blocking = tokio::task::spawn_blocking(move || {
        use std::os::windows::process::CommandExt;

        let iface_clause = match selected_iface {
            Some(ref name) if !name.is_empty() => {
                let escaped = name.replace('\'', "''");
                format!(
                    r#"$_.InterfaceAlias -like "Ethernet*" -or $_.InterfaceAlias -eq '{escaped}'"#
                )
            }
            _ => r#"$_.InterfaceAlias -like "Ethernet*""#.to_string(),
        };

        let inner_cmd = format!(
            r#"Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object {{ {iface_clause} }} | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue;
if (-not (Get-NetFirewallRule -DisplayName 'WireDrop TCP 9090,9092' -ErrorAction SilentlyContinue)) {{
    New-NetFirewallRule -DisplayName 'WireDrop TCP 9090,9092' -Direction Inbound -Protocol TCP -LocalPort 9090,9092 -Action Allow -Profile Any | Out-Null
}} else {{
    Set-NetFirewallRule -DisplayName 'WireDrop TCP 9090,9092' -Enabled True -Action Allow -Profile Any | Out-Null
}};
if (-not (Get-NetFirewallRule -DisplayName 'WireDrop UDP 9091' -ErrorAction SilentlyContinue)) {{
    New-NetFirewallRule -DisplayName 'WireDrop UDP 9091' -Direction Inbound -Protocol UDP -LocalPort 9091 -Action Allow -Profile Any | Out-Null
}} else {{
    Set-NetFirewallRule -DisplayName 'WireDrop UDP 9091' -Enabled True -Action Allow -Profile Any | Out-Null
}}"#
        );

        let encoded = encode_utf16le_base64(&inner_cmd);
        let launcher = format!(
            "Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{encoded}'"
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
    });

    let res = match tokio::time::timeout(Duration::from_secs(30), blocking).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(format!("Auto-fix task error: {e}")),
        Err(_) => Err("Elevated firewall setup timed out after 30s".to_string()),
    };

    if let Err(err) = res {
        *state.auto_fix_last_error.lock().await = Some(err.clone());
        state.notify_ui();
        return Err(err);
    }

    let status = refresh_network_status(state, true).await;
    if status.firewall_rules_present == Some(true) {
        *state.auto_fix_last_error.lock().await = None;
    } else {
        *state.auto_fix_last_error.lock().await =
            Some("Firewall rules still not detected after setup".to_string());
    }
    state.notify_ui();
    Ok(status)
}

#[cfg(not(windows))]
pub async fn trigger_windows_autofix(state: &Arc<AppState>) -> Result<NetworkStatus, String> {
    Ok(refresh_network_status(state, true).await)
}

pub async fn run_startup_autofix_with<F, Fut>(
    state: &Arc<AppState>,
    marker_path: &Path,
    now_secs: u64,
    fix_fn: F,
) -> bool
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<NetworkStatus, String>>,
{
    let fw_ok = state.network_status.read().await.firewall_rules_present == Some(true);
    if fw_ok {
        return false;
    }

    if state.auto_fix_attempted.swap(true, Ordering::SeqCst) {
        return false;
    }

    let mut marker: AutofixMarker = std::fs::read_to_string(marker_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    if marker.consecutive_failures >= 2 && now_secs.saturating_sub(marker.last_attempt_unix_secs) < 600
    {
        *state.auto_fix_last_error.lock().await = Some(
            "Automatic firewall setup paused after repeated failures — click Fix to retry manually"
                .to_string(),
        );
        return false;
    }

    match fix_fn().await {
        Ok(status) if status.firewall_rules_present == Some(true) => {
            marker.consecutive_failures = 0;
            marker.last_attempt_unix_secs = now_secs;
            if let Ok(json) = serde_json::to_string(&marker) {
                let _ = std::fs::write(marker_path, json);
            }
            *state.auto_fix_last_error.lock().await = None;
            true
        }
        Ok(_) => {
            marker.consecutive_failures = marker.consecutive_failures.saturating_add(1);
            marker.last_attempt_unix_secs = now_secs;
            if let Ok(json) = serde_json::to_string(&marker) {
                let _ = std::fs::write(marker_path, json);
            }
            *state.auto_fix_last_error.lock().await = Some(
                "Firewall rules were not verified after auto-fix — click Fix to retry".to_string(),
            );
            false
        }
        Err(err) => {
            marker.consecutive_failures = marker.consecutive_failures.saturating_add(1);
            marker.last_attempt_unix_secs = now_secs;
            if let Ok(json) = serde_json::to_string(&marker) {
                let _ = std::fs::write(marker_path, json);
            }
            *state.auto_fix_last_error.lock().await = Some(err);
            false
        }
    }
}

pub async fn maybe_run_startup_autofix(state: &Arc<AppState>) {
    let marker = autofix_marker_path();
    let now = now_unix_secs();
    let state_clone = Arc::clone(state);
    let _ = run_startup_autofix_with(state, &marker, now, move || async move {
        trigger_windows_autofix(&state_clone).await
    })
    .await;
}

pub async fn refresh_network_status(state: &Arc<AppState>, check_fw: bool) -> NetworkStatus {
    let interfaces = if check_fw {
        #[cfg(windows)]
        let win_cands = tokio::task::spawn_blocking(enumerate_windows_net_candidates)
            .await
            .unwrap_or_default();
        #[cfg(not(windows))]
        let win_cands: Vec<RawInterfaceCandidate> = Vec::new();

        {
            let mut cache = state.cached_win_adapters.write().await;
            cache.clear();
            for c in &win_cands {
                cache.insert(
                    c.ip.to_string(),
                    CachedAdapterMeta {
                        name: c.name.clone(),
                        description: c.description.clone(),
                        net_type: c.net_type.clone(),
                        media: c.media.clone(),
                        is_virtual: c.is_virtual_meta,
                        link_speed_label: c.link_speed_label.clone(),
                        link_speed_bps: c.link_speed_bps,
                    },
                );
            }
        }

        let mut all_cands = win_cands;
        all_cands.extend(enumerate_if_addrs_only());
        classify_and_prioritize_interfaces(all_cands)
    } else {
        // Pure-Rust <0.2ms poll enriched from cached Windows adapter metadata
        let cache = state.cached_win_adapters.read().await.clone();
        let mut cands = enumerate_if_addrs_only();
        for c in &mut cands {
            if let Some(meta) = cache.get(&c.ip.to_string()) {
                c.name = meta.name.clone();
                c.description = meta.description.clone();
                c.net_type = meta.net_type.clone();
                c.media = meta.media.clone();
                c.is_virtual_meta = meta.is_virtual;
                c.link_speed_label = meta.link_speed_label.clone();
                c.link_speed_bps = meta.link_speed_bps;
            }
        }
        // Keep any cached Windows APIPA/Ethernet entries if if_addrs omitted them
        let prev = state.network_status.read().await;
        for old in &prev.interfaces {
            if let Ok(ip_parsed) = old.ip.parse::<Ipv4Addr>() {
                if !cands.iter().any(|c| c.ip == ip_parsed) && cache.contains_key(&old.ip) {
                    let netmask = old
                        .netmask
                        .parse::<Ipv4Addr>()
                        .unwrap_or(Ipv4Addr::new(255, 255, 0, 0));
                    let meta = cache.get(&old.ip);
                    cands.push(RawInterfaceCandidate {
                        name: old.name.clone(),
                        description: old.description.clone(),
                        ip: ip_parsed,
                        netmask,
                        broadcast: old.broadcast.parse::<Ipv4Addr>().ok(),
                        net_type: meta.and_then(|m| m.net_type.clone()),
                        media: meta.and_then(|m| m.media.clone()),
                        is_virtual_meta: meta.and_then(|m| m.is_virtual),
                        link_speed_label: old.link_speed_label.clone(),
                        link_speed_bps: old.link_speed_bps,
                    });
                }
            }
        }
        classify_and_prioritize_interfaces(cands)
    };

    // Update cached IPv4 set snapshot
    {
        let mut ips: Vec<String> = interfaces.iter().map(|i| i.ip.clone()).collect();
        ips.sort();
        *state.last_ipv4_set.write().await = ips;
    }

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
    let link_speed_label = best.as_ref().and_then(|i| i.link_speed_label.clone());
    let link_speed_bps = best.as_ref().and_then(|i| i.link_speed_bps);
    let link_speed_capped_100m = best
        .as_ref()
        .map(|b| {
            b.is_ethernet
                && !b.is_virtual
                && b.link_speed_bps
                    .map(|bps| bps > 0 && bps <= 100_000_000)
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    let short_code = selected_ip.as_deref().and_then(compute_short_code);

    let (eth_private, fw_present) = if check_fw {
        *state.last_ps_check_at.lock().await = Some(Instant::now());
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

    let discovery_error = state.discovery_error.read().await.clone();

    let (ready, status_level, status_label) = if let Some(ref derr) = discovery_error {
        (
            false,
            "amber".to_string(),
            format!("Discovery Blocked ({derr})"),
        )
    } else if interfaces.is_empty() {
        (
            false,
            "red".to_string(),
            "No Network — Plug Ethernet".to_string(),
        )
    } else if wifi_only {
        let ip_str = selected_ip.as_deref().unwrap_or("Wi-Fi");
        (false, "amber".to_string(), format!("Wi-Fi Only • {ip_str}"))
    } else if is_apipa {
        let ip_str = selected_ip.as_deref().unwrap_or("169.254.x.x");
        match fw_present {
            Some(true) | None => (true, "green".to_string(), format!("Wired • {ip_str}")),
            Some(false) => (false, "amber".to_string(), format!("Fix • {ip_str}")),
        }
    } else {
        let ip_str = selected_ip.as_deref().unwrap_or("LAN");
        let prefix = if best.as_ref().map(|b| b.is_wifi).unwrap_or(false) {
            "Wi-Fi"
        } else {
            "Wired LAN"
        };
        match fw_present {
            Some(true) | None => (true, "green".to_string(), format!("{prefix} • {ip_str}")),
            Some(false) => (false, "amber".to_string(), format!("Fix • {ip_str}")),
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
        discovery_error,
        link_speed_label,
        link_speed_bps,
        link_speed_capped_100m,
        short_code,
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

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub reachable: bool,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

pub async fn probe_peer_reachability(ip: IpAddr, port: u16) -> ProbeResult {
    let start = Instant::now();
    let addr = SocketAddr::new(ip, port);
    match tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => ProbeResult {
            reachable: true,
            rtt_ms: Some(start.elapsed().as_millis() as u64),
            error: None,
        },
        Ok(Err(e)) => ProbeResult {
            reachable: false,
            rtt_ms: None,
            error: Some(e.to_string()),
        },
        Err(_) => ProbeResult {
            reachable: false,
            rtt_ms: None,
            error: Some("Timed out (1.5s)".to_string()),
        },
    }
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
    let pin_enabled = state.pin_hash.read().await.is_some();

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
        link_speed_label: status.link_speed_label.clone(),
        link_speed_bps: status.link_speed_bps,
        pin_enabled,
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
                targets.push((ip, Ipv4Addr::BROADCAST));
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
            *state.discovery_error.write().await = None;
            Some(sock)
        }
        Err(e) => {
            let msg = format!("UDP {} bind failed: {e}", state.discovery_port);
            eprintln!("WireDrop discovery error: {msg}");
            state.log_diag(format!("Discovery error: {msg}")).await;
            *state.discovery_error.write().await = Some(msg);
            None
        }
    };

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
                let any_active = !state.active_transfers.read().await.is_empty();
                let should_check_ps = if any_active {
                    false
                } else {
                    let last_ps = *state.last_ps_check_at.lock().await;
                    let fw_ok = state.network_status.read().await.firewall_rules_present == Some(true);
                    let mut raw_ips: Vec<String> = enumerate_if_addrs_only()
                        .into_iter()
                        .map(|c| c.ip.to_string())
                        .collect();
                    raw_ips.sort();
                    raw_ips.dedup();
                    let ips_changed = raw_ips != *state.last_ipv4_set.read().await;
                    let stale_fw = !fw_ok
                        && last_ps
                            .map(|t| t.elapsed() >= Duration::from_secs(30))
                            .unwrap_or(true);
                    last_ps.is_none() || ips_changed || stale_fw
                };

                refresh_network_status(&state, should_check_ps).await;
                send_discovery_beacons(&state).await;

                let now = now_unix_ms();
                let changed = {
                    let mut peers = state.peers.write().await;
                    let before = peers.len();
                    peers.retain(|_, p| {
                        p.manual || now.saturating_sub(p.last_seen_unix_ms) <= PEER_TIMEOUT_SECS * 1000
                    });
                    peers.len() != before
                };
                if changed {
                    state.notify_ui();
                }
            }
            res = async {
                match recv_socket {
                    Some(ref sock) => sock.recv_from(&mut recv_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((len, src_addr)) = res {
                    if let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(&recv_buf[..len]) {
                        let is_new_or_changed = {
                            let mut peers = state.peers.write().await;
                            let key = beacon.hostname.trim().to_uppercase();
                            let prev_ip = peers.get(&key).map(|p| p.ip.clone());
                            upsert_discovered_peer(
                                &mut peers,
                                &state.hostname,
                                beacon,
                                Some(src_addr.ip()),
                                now_unix_ms(),
                            );
                            peers.get(&key).map(|p| p.ip.clone()) != prev_ip
                        };
                        if is_new_or_changed {
                            state.notify_ui();
                        }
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
                link_speed_label: None,
                link_speed_bps: None,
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
                link_speed_label: None,
                link_speed_bps: None,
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
                link_speed_label: None,
                link_speed_bps: None,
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
                link_speed_label: Some("1 Gbps".to_string()),
                link_speed_bps: Some(1_000_000_000),
            },
        ];

        let sorted = classify_and_prioritize_interfaces(candidates);
        assert_eq!(sorted[0].ip, "10.0.0.25");
        assert_eq!(sorted[0].interface_type, "LAN");
        assert!(sorted[0].is_ethernet);
        assert_eq!(sorted[1].interface_type, "Wi-Fi");
    }

    #[test]
    fn deduplicates_peers_by_hostname_and_prefers_apipa() {
        let mut peers = HashMap::new();
        let now = 1_000_000u64;

        upsert_discovered_peer(
            &mut peers,
            "LOCAL-PC",
            DiscoveryBeacon {
                instance_id: "wd-1".to_string(),
                hostname: "Remote-PC".to_string(),
                ip: "192.168.18.20".to_string(),
                tcp_port: 9092,
                http_port: 9090,
                interface_name: "Wi-Fi".to_string(),
                is_apipa: false,
                auto_accept: false,
                version: "0.1.0".to_string(),
                link_speed_label: None,
                link_speed_bps: None,
                pin_enabled: false,
            },
            None,
            now,
        );
        upsert_discovered_peer(
            &mut peers,
            "LOCAL-PC",
            DiscoveryBeacon {
                instance_id: "wd-2".to_string(),
                hostname: "remote-pc".to_string(),
                ip: "169.254.55.8".to_string(),
                tcp_port: 9092,
                http_port: 9090,
                interface_name: "Ethernet".to_string(),
                is_apipa: true,
                auto_accept: false,
                version: "0.1.0".to_string(),
                link_speed_label: Some("1 Gbps".to_string()),
                link_speed_bps: Some(1_000_000_000),
                pin_enabled: false,
            },
            None,
            now + 100,
        );
        upsert_discovered_peer(
            &mut peers,
            "LOCAL-PC",
            DiscoveryBeacon {
                instance_id: "wd-3".to_string(),
                hostname: "REMOTE-PC".to_string(),
                ip: "192.168.18.20".to_string(),
                tcp_port: 9092,
                http_port: 9090,
                interface_name: "Wi-Fi".to_string(),
                is_apipa: false,
                auto_accept: false,
                version: "0.1.0".to_string(),
                link_speed_label: None,
                link_speed_bps: None,
                pin_enabled: false,
            },
            None,
            now + 200,
        );

        assert_eq!(peers.len(), 1);
        let peer = peers.get("REMOTE-PC").expect("Peer keyed by uppercase hostname");
        assert_eq!(peer.ip, "169.254.55.8");
        assert!(peer.is_apipa);
    }

    #[test]
    fn ignores_self_beacons_matching_local_hostname() {
        let mut peers = HashMap::new();
        upsert_discovered_peer(
            &mut peers,
            "DESKTOP-SELF",
            DiscoveryBeacon {
                instance_id: "other-instance".to_string(),
                hostname: "desktop-self".to_string(),
                ip: "169.254.55.7".to_string(),
                tcp_port: 9092,
                http_port: 9090,
                interface_name: "Ethernet 2".to_string(),
                is_apipa: true,
                auto_accept: false,
                version: "0.1.0".to_string(),
                link_speed_label: None,
                link_speed_bps: None,
                pin_enabled: false,
            },
            None,
            1_000_000,
        );
        assert!(peers.is_empty());
    }

    #[test]
    fn resolves_short_codes_and_ipv4() {
        assert_eq!(
            resolve_peer_address_input("#55.7", Some("192.168.18.146")).unwrap(),
            Ipv4Addr::new(169, 254, 55, 7)
        );
        assert_eq!(
            resolve_peer_address_input("#146", Some("192.168.18.10")).unwrap(),
            Ipv4Addr::new(192, 168, 18, 146)
        );
        assert_eq!(
            resolve_peer_address_input("#8", Some("169.254.55.7")).unwrap(),
            Ipv4Addr::new(169, 254, 55, 8)
        );
        assert_eq!(
            resolve_peer_address_input("10.0.0.42", None).unwrap(),
            Ipv4Addr::new(10, 0, 0, 42)
        );
        assert_eq!(compute_short_code("169.254.55.7").as_deref(), Some("#55.7"));
        assert_eq!(compute_short_code("192.168.18.146").as_deref(), Some("#146"));
    }

    #[test]
    fn encodes_utf16le_base64_for_powershell() {
        assert_eq!(encode_utf16le_base64("hi"), "aABpAA==");
    }

    #[tokio::test]
    async fn autofix_runs_at_most_once_per_session_and_respects_circuit_breaker() {
        use std::sync::atomic::AtomicUsize;

        let tmp = tempfile::TempDir::new().unwrap();
        let marker_path = tmp.path().join("autofix.json");
        let calls = Arc::new(AtomicUsize::new(0));

        let state_ok = AppState::new(tmp.path().to_path_buf());
        state_ok.network_status.write().await.firewall_rules_present = Some(true);
        let c0 = Arc::clone(&calls);
        let ran0 = run_startup_autofix_with(&state_ok, &marker_path, 1_000, || {
            let c = Arc::clone(&c0);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(NetworkStatus::default())
            }
        })
        .await;
        assert!(!ran0);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let state_a = AppState::new(tmp.path().to_path_buf());
        state_a.network_status.write().await.firewall_rules_present = Some(false);
        for _ in 0..2 {
            let c = Arc::clone(&calls);
            let _ = run_startup_autofix_with(&state_a, &marker_path, 1_000, || {
                let c = Arc::clone(&c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Err("UAC declined".to_string())
                }
            })
            .await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let state_b = AppState::new(tmp.path().to_path_buf());
        state_b.network_status.write().await.firewall_rules_present = Some(false);
        let c_b = Arc::clone(&calls);
        let _ = run_startup_autofix_with(&state_b, &marker_path, 1_010, || {
            let c = Arc::clone(&c_b);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err("UAC declined".to_string())
            }
        })
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let state_c = AppState::new(tmp.path().to_path_buf());
        state_c.network_status.write().await.firewall_rules_present = Some(false);
        let c_c = Arc::clone(&calls);
        let ran_c = run_startup_autofix_with(&state_c, &marker_path, 1_050, || {
            let c = Arc::clone(&c_c);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(NetworkStatus::default())
            }
        })
        .await;
        assert!(!ran_c);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(state_c.auto_fix_last_error.lock().await.is_some());
    }
}

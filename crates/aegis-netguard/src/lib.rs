use aegis_core::{AlertSeverity, PersistenceEntry, PortEntry};
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Common reverse-shell / C2 ports flagged when paired with newly spawned or scripting processes.
pub const SUSPICIOUS_OUTBOUND_PORTS: &[u16] = &[4444, 5555, 6666, 6667, 8443, 9001, 1337, 31337];

/// LOLBin and scripting indicators monitored in process command lines.
const LOLBIN_PATTERNS: &[(&str, &str)] = &[
    ("powershell", "-enc"),
    ("powershell", "-encodedcommand"),
    ("powershell", "frombase64string"),
    ("certutil", "-urlcache"),
    ("certutil", "-decode"),
    ("mshta", "http"),
    ("rundll32", "javascript:"),
    ("curl", "| sh"),
    ("curl", "| bash"),
    ("wget", "| sh"),
];

/// Bounded ring-buffer tracker for Nmap/Masscan-style rapid port scans.
pub struct PortScanDetector {
    window: Duration,
    threshold: usize,
    history: HashMap<IpAddr, VecDeque<(Instant, u16)>>,
}

impl PortScanDetector {
    pub fn new(window: Duration, threshold: usize) -> Self {
        Self {
            window,
            threshold,
            history: HashMap::new(),
        }
    }

    pub fn record_probe(&mut self, src_ip: IpAddr, dst_port: u16, now: Instant) -> bool {
        let queue = self.history.entry(src_ip).or_default();
        while let Some((ts, _)) = queue.front() {
            if now.duration_since(*ts) > self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        queue.push_back((now, dst_port));
        let unique_ports: HashSet<u16> = queue.iter().map(|(_, p)| *p).collect();
        unique_ports.len() >= self.threshold
    }
}

/// Inspect live TCP/UDP sockets mapped to owning PIDs and process names.
pub fn list_ports_and_alerts() -> Vec<PortEntry> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
    );

    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let Ok(sockets) = get_sockets_info(af_flags, proto_flags) else {
        return Vec::new();
    };

    let mut entries = Vec::with_capacity(sockets.len());
    for sock in sockets {
        let pid = sock.associated_pids.first().copied();
        let (proc_name, exe_path, cmdline) = pid
            .and_then(|p| sys.process(Pid::from_u32(p)))
            .map(|proc_info| {
                let name = proc_info.name().to_string_lossy().to_string();
                let exe = proc_info
                    .exe()
                    .map(|p| p.display().to_string());
                let cmd = proc_info
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" ");
                (Some(name), exe, cmd)
            })
            .unwrap_or((None, None, String::new()));

        let (protocol, local_addr, local_port, remote_addr, remote_port, state) =
            match sock.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp) => (
                    "TCP".to_string(),
                    tcp.local_addr.to_string(),
                    tcp.local_port,
                    Some(tcp.remote_addr.to_string()),
                    Some(tcp.remote_port),
                    format!("{:?}", tcp.state),
                ),
                ProtocolSocketInfo::Udp(udp) => (
                    "UDP".to_string(),
                    udp.local_addr.to_string(),
                    udp.local_port,
                    None,
                    None,
                    "LISTEN".to_string(),
                ),
            };

        let mut suspicious_reasons = Vec::new();
        let mut severity = AlertSeverity::Info;

        if let Some(rport) = remote_port {
            if SUSPICIOUS_OUTBOUND_PORTS.contains(&rport)
                && !matches!(
                    remote_addr.as_deref(),
                    Some("0.0.0.0") | Some("::") | Some("127.0.0.1") | Some("::1")
                )
            {
                suspicious_reasons.push(format!(
                    "Outbound connection to uncommon C2/reverse-shell port {rport}"
                ));
                severity = AlertSeverity::High;
            }
        }

        let cmd_lower = cmdline.to_ascii_lowercase();
        if !cmd_lower.is_empty() {
            for (tool, flag) in LOLBIN_PATTERNS {
                if cmd_lower.contains(tool) && cmd_lower.contains(flag) {
                    suspicious_reasons.push(format!("LOLBin command pattern: {tool} + {flag}"));
                    severity = severity.max(AlertSeverity::High);
                }
            }
        }

        entries.push(PortEntry {
            protocol,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            pid,
            process_name: proc_name,
            exe_path,
            suspicious_reasons,
            severity,
        });
    }

    entries.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.local_port.cmp(&b.local_port)));
    entries
}

/// Detect running packet-sniffing tools or promiscuous interfaces (Wireshark / tcpdump / Npcap).
pub fn detect_sniffers() -> Vec<String> {
    let mut alerts = Vec::new();
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    for proc_info in sys.processes().values() {
        let name = proc_info.name().to_string_lossy().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "tcpdump" | "tshark" | "dumpcap" | "wireshark" | "wireshark.exe" | "dumpcap.exe"
        ) {
            alerts.push(format!(
                "Packet capture process active: {} (PID {})",
                proc_info.name().to_string_lossy(),
                proc_info.pid()
            ));
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let flags_path = entry.path().join("flags");
                if let Ok(raw) = std::fs::read_to_string(flags_path) {
                    let trimmed = raw.trim().trim_start_matches("0x");
                    if let Ok(flags) = u32::from_str_radix(trimmed, 16) {
                        // IFF_PROMISC = 0x100
                        if (flags & 0x100) != 0 {
                            alerts.push(format!(
                                "Network interface '{}' is in PROMISCUOUS mode",
                                entry.file_name().to_string_lossy()
                            ));
                        }
                    }
                }
            }
        }
    }
    alerts
}

/// Enforce an OS outbound firewall block rule for `exe_path`.
/// Requires Administrator (`netsh advfirewall`) on Windows or root/`CAP_NET_ADMIN` on Linux.
#[cfg(target_os = "windows")]
pub fn block_app_outbound(exe_path: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let rule_name = firewall_rule_name(exe_path);
    let output = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("program={exe_path}"),
            "enable=yes",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to run netsh: {e}"))?;
    if output.status.success() {
        Ok(format!("Windows Firewall outbound block added: {rule_name}"))
    } else {
        let err = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Err(format!("Requires Administrator privileges to block via Windows Firewall: {err}"))
    }
}

#[cfg(target_os = "windows")]
pub fn unblock_app_outbound(exe_path: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let rule_name = firewall_rule_name(exe_path);
    let output = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to run netsh: {e}"))?;
    if output.status.success() {
        Ok(format!("Removed Windows Firewall rule: {rule_name}"))
    } else {
        Err("Requires Administrator privileges or rule not found".to_string())
    }
}

#[cfg(not(target_os = "windows"))]
pub fn block_app_outbound(exe_path: &str) -> Result<String, String> {
    Err(format!(
        "OS outbound firewall blocking for '{exe_path}' requires root/CAP_NET_ADMIN (nftables/iptables on Linux, pf on macOS)."
    ))
}

#[cfg(not(target_os = "windows"))]
pub fn unblock_app_outbound(exe_path: &str) -> Result<String, String> {
    Err(format!(
        "Removing OS firewall rule for '{exe_path}' requires root/CAP_NET_ADMIN."
    ))
}

#[cfg(target_os = "windows")]
fn firewall_rule_name(exe_path: &str) -> String {
    let base = std::path::Path::new(exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("app");
    format!("AegisRust Block {base}")
}

/// Terminate a process by PID after explicit user confirmation in CLI/GUI.
pub fn kill_process(pid: u32) -> Result<(), String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let Some(proc_info) = sys.process(Pid::from_u32(pid)) else {
        return Err(format!("process {pid} not found"));
    };
    if proc_info.kill() {
        Ok(())
    } else {
        Err(format!("failed to terminate PID {pid} (permission denied?)"))
    }
}

/// Snapshot OS startup & persistence locations (non-destructive read-only inspection).
pub fn list_persistence_entries() -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = dirs::data_dir() {
            let startup = appdata
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup");
            scan_persistence_dir(&startup, "Windows Startup Folder", &mut entries);
        }
        scan_windows_run_key(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "Registry HKCU Run",
            &mut entries,
        );
        scan_windows_run_key(
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            "Registry HKLM Run",
            &mut entries,
        );
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(home) = dirs::home_dir() {
            scan_persistence_dir(&home.join(".config/autostart"), "XDG Autostart", &mut entries);
            scan_persistence_dir(
                &home.join(".config/systemd/user"),
                "Systemd User Units",
                &mut entries,
            );
        }
        scan_persistence_dir(std::path::Path::new("/etc/cron.d"), "System Cron", &mut entries);
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            scan_persistence_dir(
                &home.join("Library/LaunchAgents"),
                "macOS LaunchAgents",
                &mut entries,
            );
        }
    }

    entries
}

#[cfg(target_os = "windows")]
fn scan_windows_run_key(key: &str, source: &str, out: &mut Vec<PersistenceEntry>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(output) = std::process::Command::new("reg")
        .args(["query", key])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HKEY_") {
            continue;
        }
        let mut parts = trimmed.splitn(3, "    ");
        let Some(name) = parts.next() else {
            continue;
        };
        let _reg_type = parts.next();
        let target = parts.next().unwrap_or("").trim().to_string();
        let lower = target.to_ascii_lowercase();
        let suspicious = lower.contains("powershell")
            || lower.contains("wscript")
            || lower.contains("mshta")
            || lower.contains("\\temp\\")
            || lower.contains("rundll32");
        out.push(PersistenceEntry {
            source: source.to_string(),
            name: name.trim().to_string(),
            target,
            severity: if suspicious {
                AlertSeverity::High
            } else {
                AlertSeverity::Info
            },
            suspicious,
            reason: if suspicious {
                Some("Run key invokes script/LOLBin or Temp path".to_string())
            } else {
                None
            },
        });
    }
}

fn scan_persistence_dir(
    dir: &std::path::Path,
    source: &str,
    out: &mut Vec<PersistenceEntry>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten().take(128) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        let suspicious = lower.ends_with(".ps1")
            || lower.ends_with(".vbs")
            || lower.ends_with(".bat")
            || lower.ends_with(".hta");
        out.push(PersistenceEntry {
            source: source.to_string(),
            name,
            target: path.display().to_string(),
            severity: if suspicious {
                AlertSeverity::Medium
            } else {
                AlertSeverity::Info
            },
            suspicious,
            reason: if suspicious {
                Some("Script-based startup item warrants verification".to_string())
            } else {
                None
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn detects_rapid_port_scan_in_ring_buffer() {
        let mut detector = PortScanDetector::new(Duration::from_secs(3), 16);
        let attacker = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let now = Instant::now();
        for port in 1..=15u16 {
            assert!(!detector.record_probe(attacker, port, now));
        }
        assert!(detector.record_probe(attacker, 16, now));
    }

    #[test]
    fn expires_old_port_probes_outside_window() {
        let mut detector = PortScanDetector::new(Duration::from_secs(3), 5);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let t0 = Instant::now();
        for port in 1..=4u16 {
            detector.record_probe(ip, port, t0);
        }
        let later = t0 + Duration::from_secs(5);
        assert!(!detector.record_probe(ip, 100, later));
    }
}

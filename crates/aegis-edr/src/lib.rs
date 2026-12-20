pub mod persistence;
pub use persistence::PersistenceWatcher;

use aegis_core::{AlertSeverity, ThreatCategory};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
#[cfg(not(unix))]
use sysinfo::Pid;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

/// Suspicious parent -> child process spawn pairs associated with Office/browser/PDF exploitation.
const SUSPICIOUS_SPAWN_CHAINS: &[(&str, &str, &str)] = &[
    ("winword", "powershell", "Office Word spawned PowerShell"),
    ("winword", "cmd", "Office Word spawned Command Prompt"),
    ("winword", "mshta", "Office Word spawned mshta LOLBin"),
    ("winword", "wscript", "Office Word spawned Windows Script Host"),
    ("excel", "powershell", "Office Excel spawned PowerShell"),
    ("excel", "cmd", "Office Excel spawned Command Prompt"),
    ("excel", "certutil", "Office Excel spawned certutil"),
    ("outlook", "powershell", "Outlook spawned PowerShell"),
    ("outlook", "mshta", "Outlook spawned mshta LOLBin"),
    ("acrord32", "powershell", "Acrobat Reader spawned PowerShell"),
    ("acrord32", "cmd", "Acrobat Reader spawned Command Prompt"),
    ("acrobat", "rundll32", "Acrobat spawned rundll32"),
    ("chrome", "powershell", "Browser spawned PowerShell"),
    ("msedge", "powershell", "Browser spawned PowerShell"),
    ("firefox", "powershell", "Browser spawned PowerShell"),
    ("wmiprvse", "powershell", "WMI provider spawned PowerShell"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorAlert {
    pub severity: AlertSeverity,
    pub category: ThreatCategory,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub detail: String,
    pub detected_at: DateTime<Utc>,
}

/// Record of a deployed ransomware canary (honeypot) file and its baseline SHA-256.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryRecord {
    pub path: PathBuf,
    pub baseline_sha256: String,
}

const CANARY_CONTENT: &[u8] =
    b"AegisRust ransomware tripwire canary file. Do not modify or delete this decoy document.";

/// Deploy benign decoy canary files inside `dirs` for early ransomware-tampering detection.
pub fn deploy_canaries(dirs: &[PathBuf]) -> Vec<CanaryRecord> {
    let baseline = hex::encode(Sha256::digest(CANARY_CONTENT));
    let mut records = Vec::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let path = dir.join(".aegis_canary_do_not_touch.txt");
        if fs::write(&path, CANARY_CONTENT).is_ok() {
            records.push(CanaryRecord {
                path,
                baseline_sha256: baseline.clone(),
            });
        }
    }
    records
}

/// Verify canary files against baseline SHA-256 digests. Returns alerts for any tampered/deleted decoy.
pub fn check_canaries(canaries: &[CanaryRecord]) -> Vec<BehaviorAlert> {
    let mut alerts = Vec::new();
    for c in canaries {
        match fs::read(&c.path) {
            Ok(bytes) => {
                let actual = hex::encode(Sha256::digest(&bytes));
                if actual != c.baseline_sha256 {
                    alerts.push(BehaviorAlert {
                        severity: AlertSeverity::Critical,
                        category: ThreatCategory::RansomwareBehavior,
                        pid: None,
                        process_name: None,
                        detail: format!(
                            "Ransomware canary modified: {} (SHA-256 mismatch)",
                            c.path.display()
                        ),
                        detected_at: Utc::now(),
                    });
                }
            }
            Err(_) => {
                alerts.push(BehaviorAlert {
                    severity: AlertSeverity::High,
                    category: ThreatCategory::RansomwareBehavior,
                    pid: None,
                    process_name: None,
                    detail: format!(
                        "Ransomware canary missing or unreadable (possible deletion/rename): {}",
                        c.path.display()
                    ),
                    detected_at: Utc::now(),
                });
            }
        }
    }
    alerts
}

/// Sliding-window ransomware burst detector tracking file modification velocity
/// combined with high-entropy / encryption delta jumps per scope key (e.g., PID or folder).
pub struct RansomwareBurstDetector {
    window: Duration,
    min_events: usize,
    entropy_jump_threshold: f64,
    history: HashMap<String, VecDeque<(Instant, f64, f64)>>,
}

impl RansomwareBurstDetector {
    pub fn new(window: Duration, min_events: usize, entropy_jump_threshold: f64) -> Self {
        Self {
            window,
            min_events,
            entropy_jump_threshold,
            history: HashMap::new(),
        }
    }

    pub fn default_policy() -> Self {
        Self::new(Duration::from_secs(5), 8, 1.8)
    }

    /// Record a file modification with `(entropy_before, entropy_after)`.
    /// Returns `Some(BehaviorAlert)` when burst velocity and average entropy jump cross thresholds.
    pub fn record_write(
        &mut self,
        scope_key: &str,
        entropy_before: f64,
        entropy_after: f64,
        now: Instant,
    ) -> Option<BehaviorAlert> {
        let queue = self.history.entry(scope_key.to_string()).or_default();
        while let Some((ts, _, _)) = queue.front() {
            if now.duration_since(*ts) > self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        queue.push_back((now, entropy_before, entropy_after));

        if queue.len() < self.min_events {
            return None;
        }
        let high_delta_count = queue
            .iter()
            .filter(|(_, before, after)| {
                *after >= 7.0 && (*after - *before) >= self.entropy_jump_threshold
            })
            .count();

        if high_delta_count >= self.min_events {
            return Some(BehaviorAlert {
                severity: AlertSeverity::Critical,
                category: ThreatCategory::RansomwareBehavior,
                pid: scope_key.parse::<u32>().ok(),
                process_name: None,
                detail: format!(
                    "Mass-encryption burst detected on scope '{scope_key}': {high_delta_count} high-entropy writes within {}s",
                    self.window.as_secs()
                ),
                detected_at: Utc::now(),
            });
        }
        None
    }
}

/// Pure correlation helper so parent-child detection is 100% unit-testable without spawning malware.
pub fn match_suspicious_spawn(parent_name: &str, child_name: &str) -> Option<&'static str> {
    let p = parent_name.to_ascii_lowercase();
    let c = child_name.to_ascii_lowercase();
    for (pat_parent, pat_child, reason) in SUSPICIOUS_SPAWN_CHAINS {
        if p.contains(pat_parent) && c.contains(pat_child) {
            return Some(*reason);
        }
    }
    None
}

/// Inspect running OS process trees for suspicious parent -> child execution chains.
pub fn detect_suspicious_process_trees() -> Vec<BehaviorAlert> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
    );

    let mut alerts = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let Some(ppid) = proc_info.parent() else {
            continue;
        };
        let Some(parent) = sys.process(ppid) else {
            continue;
        };
        let parent_name = parent.name().to_string_lossy();
        let child_name = proc_info.name().to_string_lossy();

        if let Some(reason) = match_suspicious_spawn(&parent_name, &child_name) {
            alerts.push(BehaviorAlert {
                severity: AlertSeverity::High,
                category: ThreatCategory::LolBinAbuse,
                pid: Some(pid.as_u32()),
                process_name: Some(child_name.to_string()),
                detail: format!(
                    "{reason}: {parent_name} (PID {}) -> {child_name} (PID {})",
                    ppid.as_u32(),
                    pid.as_u32()
                ),
                detected_at: Utc::now(),
            });
        }
    }
    alerts
}

/// Suspend a misbehaving process (implemented via `kill -STOP` on Unix).
/// Note: Windows `NtSuspendProcess` requires elevated privileges and is documented in `CRITICAL_GAP_ANALYSIS.md`.
#[cfg(unix)]
pub fn suspend_process(pid: u32) -> Result<(), String> {
    let status = std::process::Command::new("kill")
        .args(["-STOP", &pid.to_string()])
        .status()
        .map_err(|e| format!("failed to invoke kill -STOP: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("kill -STOP failed for PID {pid}"))
    }
}

#[cfg(not(unix))]
pub fn suspend_process(pid: u32) -> Result<(), String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true);
    if sys.process(Pid::from_u32(pid)).is_none() {
        return Err(format!("PID {pid} not found"));
    }
    Err("process suspension (NtSuspendProcess) is pending elevated Windows support; use KILL PID in Port Guard".to_string())
}

/// Verify canary integrity from a single path helper.
pub fn is_canary_intact(path: &Path, expected_sha256: &str) -> bool {
    fs::read(path)
        .map(|b| hex::encode(Sha256::digest(&b)) == expected_sha256)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_office_powershell_spawn_chain() {
        assert!(match_suspicious_spawn("WINWORD.EXE", "powershell.exe").is_some());
        assert!(match_suspicious_spawn("EXCEL.EXE", "cmd.exe").is_some());
        assert!(match_suspicious_spawn("explorer.exe", "notepad.exe").is_none());
    }

    #[test]
    fn detects_ransomware_burst_only_on_high_entropy_writes() {
        let mut detector = RansomwareBurstDetector::new(Duration::from_secs(5), 4, 2.0);
        let t0 = Instant::now();
        // Normal low-entropy edits should not trigger.
        for _ in 0..10 {
            assert!(detector.record_write("4242", 4.0, 4.2, t0).is_none());
        }
        // Rapid entropy-jump edits must trigger on the 4th write.
        for i in 0..3 {
            assert!(detector
                .record_write("9999", 4.1, 7.8, t0 + Duration::from_millis(i * 100))
                .is_none());
        }
        let alert = detector.record_write("9999", 4.0, 7.9, t0 + Duration::from_millis(350));
        assert!(alert.is_some());
        assert_eq!(alert.unwrap().severity, AlertSeverity::Critical);
    }

    #[test]
    fn canary_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let canaries = deploy_canaries(&[dir.path().to_path_buf()]);
        assert_eq!(canaries.len(), 1);
        assert!(check_canaries(&canaries).is_empty());

        fs::write(&canaries[0].path, b"ENCRYPTED_BY_MOCK_RANSOMWARE").unwrap();
        let alerts = check_canaries(&canaries);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AlertSeverity::Critical);
    }
}

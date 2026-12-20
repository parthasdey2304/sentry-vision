use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    Clean,
    KnownMalwareHash,
    EicarTest,
    YaraRuleMatch,
    PackedHighEntropy,
    SuspiciousScript,
    RansomwareBehavior,
    PortScan,
    ReverseShell,
    PromiscuousSniffer,
    LolBinAbuse,
    PersistenceChange,
    CredentialAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    Clean,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFinding {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub entropy: f64,
    pub binary_format: String,
    pub verdict: ScanVerdict,
    pub severity: AlertSeverity,
    pub category: ThreatCategory,
    pub matched_rules: Vec<String>,
    pub reasons: Vec<String>,
    pub scanned_at: DateTime<Utc>,
}

impl ScanFinding {
    pub fn is_threat(&self) -> bool {
        !matches!(self.verdict, ScanVerdict::Clean)
    }

    pub fn short_hash(&self) -> String {
        if self.sha256.len() > 16 {
            format!("{}…", &self.sha256[..16])
        } else {
            self.sha256.clone()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scanned_files: u64,
    pub total_bytes: u64,
    pub threats_found: u64,
    pub current_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub scanned_files: u64,
    pub skipped_files: u64,
    pub total_bytes: u64,
    pub threats: Vec<ScanFinding>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: PathBuf,
    pub vault_file: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub reason: String,
    pub category: ThreatCategory,
    pub quarantined_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortEntry {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub exe_path: Option<String>,
    pub suspicious_reasons: Vec<String>,
    pub severity: AlertSeverity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub source: String,
    pub name: String,
    pub target: String,
    pub severity: AlertSeverity,
    pub suspicious: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanerEntry {
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanerCategorySummary {
    pub id: String,
    pub label: String,
    pub description: String,
    pub file_count: u64,
    pub reclaimable_bytes: u64,
    pub safe_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldStatus {
    pub version: String,
    pub daemon_running: bool,
    pub rss_mb: f64,
    pub uptime_secs: u64,
    pub realtime_guard: bool,
    pub ransomware_shield: bool,
    pub netguard_active: bool,
    pub webcam_alert: bool,
    pub total_scans: u64,
    pub threats_blocked: u64,
    pub quarantined_count: usize,
    pub signature_count: usize,
    pub os: String,
    pub arch: String,
}

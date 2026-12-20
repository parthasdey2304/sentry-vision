use crate::types::{
    AlertSeverity, CleanerCategorySummary, PortEntry, QuarantineRecord, ScanFinding, ShieldStatus,
    ThreatCategory,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Cross-platform local IPC endpoint:
/// - Windows: Named pipe (`\\.\pipe\aegisrust-daemon`)
/// - Unix: Domain socket (`/tmp/aegisrust-daemon.sock` or `$XDG_RUNTIME_DIR`)
pub fn default_ipc_endpoint() -> String {
    #[cfg(target_os = "windows")]
    {
        r"\\.\pipe\aegisrust-daemon".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
            return format!("{runtime}/aegisrust-daemon.sock");
        }
        "/tmp/aegisrust-daemon.sock".to_string()
    }
}

/// Real-time security alert pushed from daemon/guards to the interactive pop-up modal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlertEvent {
    pub id: String,
    pub severity: AlertSeverity,
    pub category: ThreatCategory,
    pub source: String,
    pub app_name: Option<String>,
    pub pid: Option<u32>,
    pub file_path: Option<PathBuf>,
    pub remote_endpoint: Option<String>,
    pub action_attempted: String,
    pub summary: String,
    pub timestamp: DateTime<Utc>,
}

/// User decision sent back from the interactive pop-up modal to enforce immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    BlockAndKill,
    QuarantineFile,
    AllowOnce,
    TrustApp,
}

/// Authenticated IPC request wrapper preventing unauthorized local processes
/// from sending forged commands (e.g., Shutdown or RestoreQuarantine).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequestEnvelope {
    pub token: String,
    pub request: IpcRequest,
}

/// Constant-time string comparison to avoid timing side-channels on IPC tokens.
pub fn verify_ipc_token(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Load existing 64-hex IPC token or generate and persist a fresh random 256-bit token.
pub fn load_or_create_ipc_token(token_path: &Path) -> io::Result<String> {
    if token_path.exists() {
        let existing = fs::read_to_string(token_path)?.trim().to_string();
        if existing.len() == 64 && existing.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(existing);
        }
    }
    if let Some(parent) = token_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut raw = [0u8; 32];
    fill_os_random(&mut raw)?;
    let token = hex::encode(raw);
    fs::write(token_path, &token)?;
    restrict_token_perms(token_path);
    Ok(token)
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom")?;
    f.read_exact(buf)
}

#[cfg(not(unix))]
fn fill_os_random(buf: &mut [u8]) -> io::Result<()> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(now.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(format!("{:?}", buf.as_ptr()).as_bytes());
    let digest = hasher.finalize();
    for (dst, src) in buf.iter_mut().zip(digest.iter().cycle()) {
        *dst = *src;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_token_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_token_perms(_path: &Path) {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    ScanPath { path: PathBuf },
    ListPorts,
    ListQuarantine,
    RestoreQuarantine { id: String },
    ShredQuarantine { id: String },
    AnalyzeCleaner,
    SetShieldToggle { key: String, enabled: bool },
    PollAlerts,
    SubmitDecision { alert_id: String, action: AlertAction },
    BlockApp { exe_path: String },
    UnblockApp { exe_path: String },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong { version: String },
    Status(ShieldStatus),
    ScanFindings { findings: Vec<ScanFinding> },
    Ports { entries: Vec<PortEntry> },
    Quarantine { records: Vec<QuarantineRecord> },
    Cleaner { categories: Vec<CleanerCategorySummary> },
    Alerts { events: Vec<SecurityAlertEvent> },
    DecisionApplied { alert_id: String, action: AlertAction, message: String },
    Ok { message: String },
    Error { message: String },
}

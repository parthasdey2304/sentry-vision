use crate::types::{CleanerCategorySummary, PortEntry, QuarantineRecord, ScanFinding, ShieldStatus};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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
    Ok { message: String },
    Error { message: String },
}

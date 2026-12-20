pub mod analyzer;
pub mod config;
pub mod ipc;
pub mod paths;
pub mod startup;
pub mod types;

pub use analyzer::{
    calculate_shannon_entropy, detect_binary_format, is_high_entropy, stream_file_metrics,
    BinaryFormat, FileMetrics,
};
pub use config::AegisConfig;
pub use ipc::{
    default_ipc_endpoint, load_or_create_ipc_token, verify_ipc_token, AlertAction, IpcRequest,
    IpcRequestEnvelope, IpcResponse, SecurityAlertEvent,
};
pub use paths::AegisPaths;
pub use startup::{
    disable_autostart, enable_autostart, ensure_daemon_running, is_autostart_enabled,
    linux_autostart_desktop_content, linux_daemon_systemd_unit, macos_launch_agent_plist,
};
pub use types::{
    AlertSeverity, CleanerCategorySummary, CleanerEntry, PersistenceEntry, PortEntry,
    QuarantineRecord, ScanFinding, ScanProgress, ScanReport, ScanVerdict, ShieldStatus,
    ThreatCategory,
};

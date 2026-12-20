pub mod analyzer;
pub mod config;
pub mod ipc;
pub mod paths;
pub mod types;

pub use analyzer::{
    calculate_shannon_entropy, detect_binary_format, is_high_entropy, stream_file_metrics,
    BinaryFormat, FileMetrics,
};
pub use config::AegisConfig;
pub use ipc::{
    default_ipc_endpoint, load_or_create_ipc_token, verify_ipc_token, IpcRequest,
    IpcRequestEnvelope, IpcResponse,
};
pub use paths::AegisPaths;
pub use types::{
    AlertSeverity, CleanerCategorySummary, CleanerEntry, PersistenceEntry, PortEntry,
    QuarantineRecord, ScanFinding, ScanProgress, ScanReport, ScanVerdict, ShieldStatus,
    ThreatCategory,
};

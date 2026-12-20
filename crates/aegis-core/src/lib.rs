pub mod analyzer;
pub mod ipc;
pub mod paths;
pub mod types;

pub use analyzer::{
    calculate_shannon_entropy, detect_binary_format, is_high_entropy, stream_file_metrics,
    BinaryFormat, FileMetrics,
};
pub use ipc::{default_ipc_endpoint, IpcRequest, IpcResponse};
pub use paths::AegisPaths;
pub use types::{
    AlertSeverity, CleanerCategorySummary, CleanerEntry, PersistenceEntry, PortEntry,
    QuarantineRecord, ScanFinding, ScanProgress, ScanReport, ScanVerdict, ShieldStatus,
    ThreatCategory,
};

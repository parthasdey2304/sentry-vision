use aegis_cleaner::{analyze_categories, default_categories};
use aegis_core::{
    default_ipc_endpoint, load_or_create_ipc_token, verify_ipc_token, AegisPaths, AlertAction,
    IpcRequest, IpcRequestEnvelope, IpcResponse, SecurityAlertEvent, ShieldStatus,
};
use aegis_netguard::{block_app_outbound, kill_process, list_ports_and_alerts, unblock_app_outbound};
use aegis_quarantine::QuarantineVault;
use aegis_realtime::{RealtimeConfig, RealtimeGuard};
use aegis_signatures::ScanEngine;
use anyhow::Result;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use sysinfo::{get_current_pid, Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Notify;
use tracing::{info, warn};

const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024 * 1024;

struct DaemonState {
    started_at: Instant,
    engine: Arc<ScanEngine>,
    vault: QuarantineVault,
    ipc_token: String,
    alerts: std::sync::Mutex<Vec<SecurityAlertEvent>>,
    realtime_guard: AtomicBool,
    ransomware_shield: AtomicBool,
    netguard_active: AtomicBool,
    webcam_alert: AtomicBool,
    total_scans: AtomicU64,
    threats_blocked: AtomicU64,
    shutdown: Notify,
}

impl DaemonState {
    fn status(&self) -> ShieldStatus {
        let rss_mb = current_process_rss_mb();
        let quarantined_count = self.vault.list().map(|v| v.len()).unwrap_or(0);
        ShieldStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            daemon_running: true,
            rss_mb: (rss_mb * 10.0).round() / 10.0,
            uptime_secs: self.started_at.elapsed().as_secs(),
            realtime_guard: self.realtime_guard.load(Ordering::Relaxed),
            ransomware_shield: self.ransomware_shield.load(Ordering::Relaxed),
            netguard_active: self.netguard_active.load(Ordering::Relaxed),
            webcam_alert: self.webcam_alert.load(Ordering::Relaxed),
            total_scans: self.total_scans.load(Ordering::Relaxed),
            threats_blocked: self.threats_blocked.load(Ordering::Relaxed),
            quarantined_count,
            signature_count: self.engine.signature_count(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        }
    }

    fn handle_request(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Pong {
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            IpcRequest::Status => IpcResponse::Status(self.status()),
            IpcRequest::ScanPath { path } => {
                let report = self.engine.scan_path(&path, MAX_SCAN_FILE_BYTES);
                self.total_scans
                    .fetch_add(report.scanned_files, Ordering::Relaxed);
                self.threats_blocked
                    .fetch_add(report.threats.len() as u64, Ordering::Relaxed);
                IpcResponse::ScanFindings {
                    findings: report.threats,
                }
            }
            IpcRequest::ListPorts => IpcResponse::Ports {
                entries: list_ports_and_alerts(),
            },
            IpcRequest::ListQuarantine => match self.vault.list() {
                Ok(records) => IpcResponse::Quarantine { records },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            IpcRequest::RestoreQuarantine { id } => match self.vault.restore(&id, None) {
                Ok(path) => IpcResponse::Ok {
                    message: format!("Restored to {}", path.display()),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            IpcRequest::ShredQuarantine { id } => match self.vault.shred(&id) {
                Ok(()) => IpcResponse::Ok {
                    message: format!("Shredded quarantine record {id}"),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            IpcRequest::AnalyzeCleaner => {
                let cats = default_categories();
                IpcResponse::Cleaner {
                    categories: analyze_categories(&cats),
                }
            }
            IpcRequest::SetShieldToggle { key, enabled } => {
                match key.as_str() {
                    "realtime_guard" => self.realtime_guard.store(enabled, Ordering::Relaxed),
                    "ransomware_shield" => self.ransomware_shield.store(enabled, Ordering::Relaxed),
                    "netguard_active" => self.netguard_active.store(enabled, Ordering::Relaxed),
                    "webcam_alert" => self.webcam_alert.store(enabled, Ordering::Relaxed),
                    other => {
                        return IpcResponse::Error {
                            message: format!("unknown toggle key: {other}"),
                        }
                    }
                }
                IpcResponse::Ok {
                    message: format!("{key}={enabled}"),
                }
            }
            IpcRequest::PollAlerts => {
                let events = self
                    .alerts
                    .lock()
                    .map(|l| l.clone())
                    .unwrap_or_default();
                IpcResponse::Alerts { events }
            }
            IpcRequest::SubmitDecision { alert_id, action } => {
                let removed = self
                    .alerts
                    .lock()
                    .ok()
                    .and_then(|mut list| {
                        let pos = list.iter().position(|a| a.id == alert_id)?;
                        Some(list.remove(pos))
                    });
                let msg = match (removed, action) {
                    (Some(ev), AlertAction::BlockAndKill) => {
                        if let Some(pid) = ev.pid {
                            match kill_process(pid) {
                                Ok(()) => format!("Terminated PID {pid}"),
                                Err(e) => e,
                            }
                        } else {
                            "Blocked alert (no active PID)".to_string()
                        }
                    }
                    (Some(ev), AlertAction::QuarantineFile) => {
                        if let Some(path) = ev.file_path {
                            match self.vault.quarantine_file(&path, ev.summary, ev.category) {
                                Ok(rec) => format!("Quarantined as {}", rec.id),
                                Err(e) => e.to_string(),
                            }
                        } else {
                            "No file path associated with alert".to_string()
                        }
                    }
                    (Some(_), AlertAction::AllowOnce) => "Allowed once".to_string(),
                    (Some(_), AlertAction::TrustApp) => "Marked app trusted".to_string(),
                    (None, _) => format!("Alert {alert_id} not found"),
                };
                IpcResponse::DecisionApplied {
                    alert_id,
                    action,
                    message: msg,
                }
            }
            IpcRequest::BlockApp { exe_path } => match block_app_outbound(&exe_path) {
                Ok(message) => IpcResponse::Ok { message },
                Err(message) => IpcResponse::Error { message },
            },
            IpcRequest::UnblockApp { exe_path } => match unblock_app_outbound(&exe_path) {
                Ok(message) => IpcResponse::Ok { message },
                Err(message) => IpcResponse::Error { message },
            },
            IpcRequest::Shutdown => {
                self.shutdown.notify_waiters();
                IpcResponse::Ok {
                    message: "shutting down".to_string(),
                }
            }
        }
    }
}

fn current_process_rss_mb() -> f64 {
    let Ok(pid) = get_current_pid() else {
        return 0.0;
    };
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[Pid::from_u32(pid.as_u32())]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    sys.process(pid)
        .map(|p| p.memory() as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let paths = AegisPaths::discover();
    paths.ensure_dirs()?;

    let engine = Arc::new(
        ScanEngine::from_hash_db_path(&paths.hash_db_path).unwrap_or_else(|e| {
            warn!("hash db unavailable ({e}), continuing with built-in rules");
            ScanEngine::default()
        }),
    );
    let vault = QuarantineVault::open(paths.quarantine_dir.clone())?;
    let ipc_token = load_or_create_ipc_token(&paths.data_dir.join("ipc.token"))?;

    let state = Arc::new(DaemonState {
        started_at: Instant::now(),
        engine: Arc::clone(&engine),
        vault,
        ipc_token,
        alerts: std::sync::Mutex::new(Vec::new()),
        realtime_guard: AtomicBool::new(true),
        ransomware_shield: AtomicBool::new(true),
        netguard_active: AtomicBool::new(true),
        webcam_alert: AtomicBool::new(true),
        total_scans: AtomicU64::new(0),
        threats_blocked: AtomicU64::new(0),
        shutdown: Notify::new(),
    });

    // Keep realtime watcher alive for the daemon lifetime.
    let _guard = match RealtimeGuard::start(RealtimeConfig::default(), Arc::clone(&engine)) {
        Ok(mut g) => {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                while let Some(finding) = g.findings_rx.recv().await {
                    st.threats_blocked.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut list) = st.alerts.lock() {
                        list.insert(
                            0,
                            SecurityAlertEvent {
                                id: format!("rt-{}", chrono::Utc::now().timestamp_millis()),
                                severity: finding.severity,
                                category: finding.category,
                                source: "Download Guard".to_string(),
                                app_name: finding
                                    .path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .map(|s| s.to_string()),
                                pid: None,
                                file_path: Some(finding.path.clone()),
                                remote_endpoint: None,
                                action_attempted: "Suspicious file landed on disk".to_string(),
                                summary: finding.reasons.join("; "),
                                timestamp: finding.scanned_at,
                            },
                        );
                        list.truncate(100);
                    }
                    warn!(
                        "realtime threat detected: {} ({:?})",
                        finding.path.display(),
                        finding.category
                    );
                }
            });
            Some(())
        }
        Err(e) => {
            warn!("realtime guard disabled: {e}");
            None
        }
    };

    let endpoint = default_ipc_endpoint();
    info!(
        "aegis-daemon started (RSS: {:.1} MB, IPC: {endpoint})",
        current_process_rss_mb()
    );

    serve_ipc(&endpoint, state).await
}

async fn handle_line<S>(stream: S, state: Arc<DaemonState>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let response = match serde_json::from_str::<IpcRequestEnvelope>(&line) {
            Ok(env) if verify_ipc_token(&state.ipc_token, &env.token) => {
                state.handle_request(env.request)
            }
            Ok(_) => IpcResponse::Error {
                message: "unauthorized IPC token".to_string(),
            },
            Err(e) => IpcResponse::Error {
                message: format!("invalid authenticated IPC envelope JSON: {e}"),
            },
        };
        if let Ok(mut out) = serde_json::to_string(&response) {
            out.push('\n');
            if writer.write_all(out.as_bytes()).await.is_err() {
                break;
            }
        }
    }
}

#[cfg(target_os = "windows")]
async fn serve_ipc(endpoint: &str, state: Arc<DaemonState>) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    loop {
        let server = ServerOptions::new().create(endpoint)?;
        tokio::select! {
            res = server.connect() => {
                if res.is_ok() {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        handle_line(server, st).await;
                    });
                }
            }
            _ = state.shutdown.notified() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
async fn serve_ipc(endpoint: &str, state: Arc<DaemonState>) -> Result<()> {
    use tokio::net::UnixListener;
    let _ = std::fs::remove_file(endpoint);
    let listener = UnixListener::bind(endpoint)?;
    loop {
        tokio::select! {
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        handle_line(stream, st).await;
                    });
                }
            }
            _ = state.shutdown.notified() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    let _ = std::fs::remove_file(endpoint);
    Ok(())
}

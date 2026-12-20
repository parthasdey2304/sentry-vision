use aegis_core::ScanFinding;
use aegis_signatures::ScanEngine;
use anyhow::Result;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// Maximum queued filesystem events (bounded channel protects 4 GB RAM machines).
pub const EVENT_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
pub struct RealtimeConfig {
    pub watch_paths: Vec<PathBuf>,
    pub send_toasts: bool,
    pub max_file_bytes: u64,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        let mut watch_paths = Vec::new();
        if let Some(dl) = dirs::download_dir() {
            watch_paths.push(dl);
        }
        if let Some(desk) = dirs::desktop_dir() {
            watch_paths.push(desk);
        }
        #[cfg(target_os = "windows")]
        if let Some(appdata) = dirs::data_dir() {
            let startup = appdata
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup");
            if startup.exists() {
                watch_paths.push(startup);
            }
        }
        Self {
            watch_paths,
            send_toasts: true,
            max_file_bytes: 256 * 1024 * 1024, // 256 MiB
        }
    }
}

/// Check whether a file carries Windows Mark-of-the-Web (`:Zone.Identifier` ADS),
/// indicating it originated from the internet / browser download.
pub fn has_mark_of_the_web(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let ads_path = format!("{}:Zone.Identifier", path.display());
        std::fs::metadata(ads_path).is_ok()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        false
    }
}

/// Check whether Linux `fanotify` pre-execution permission blocking (`CAP_SYS_ADMIN`)
/// is likely available. Falls back gracefully to asynchronous `notify` when unprivileged.
pub fn fanotify_preexec_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find(|l| l.starts_with("CapEff:")).and_then(|l| {
                    let hex_str = l.split_whitespace().nth(1)?;
                    let caps = u64::from_str_radix(hex_str, 16).ok()?;
                    // CAP_SYS_ADMIN = bit 21
                    Some((caps & (1u64 << 21)) != 0)
                })
            })
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn should_ignore_temp_download(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "crdownload" | "part" | "tmp" | "opdownload"
    )
}

pub fn emit_threat_toast(finding: &ScanFinding) {
    let file_name = finding
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let summary = format!(
        "AegisRust Blocked {:?}: {file_name}",
        finding.severity
    );
    let body = if finding.reasons.is_empty() {
        format!(
            "SHA-256 {} | Entropy {:.2}",
            finding.short_hash(),
            finding.entropy
        )
    } else {
        format!(
            "{} (Entropy {:.2}, {})",
            finding.reasons.join("; "),
            finding.entropy,
            finding.short_hash()
        )
    };

    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    {
        if let Err(e) = notify_rust::Notification::new()
            .summary(&summary)
            .body(&body)
            .timeout(notify_rust::Timeout::Milliseconds(8000))
            .show()
        {
            debug!("OS toast notification unavailable: {e}");
        }
    }
}

pub struct RealtimeGuard {
    _watcher: RecommendedWatcher,
    pub findings_rx: mpsc::Receiver<ScanFinding>,
}

impl RealtimeGuard {
    /// Start watching configured directories using OS-native file events
    /// (`ReadDirectoryChangesW` on Windows, `inotify` on Linux, `FSEvents` on macOS).
    pub fn start(config: RealtimeConfig, engine: Arc<ScanEngine>) -> Result<Self> {
        let (path_tx, mut path_rx) = mpsc::channel::<PathBuf>(EVENT_CHANNEL_CAPACITY);
        let (findings_tx, findings_rx) = mpsc::channel::<ScanFinding>(EVENT_CHANNEL_CAPACITY);

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(event) = res else {
                return;
            };
            if !matches!(
                event.kind,
                EventKind::Create(_) | EventKind::Modify(_)
            ) {
                return;
            }
            for path in event.paths {
                if path.is_file() && !should_ignore_temp_download(&path) {
                    let _ = path_tx.try_send(path);
                }
            }
        })?;

        for path in &config.watch_paths {
            if path.exists() {
                if let Err(e) = watcher.watch(path, RecursiveMode::Recursive) {
                    warn!("failed to watch {}: {e}", path.display());
                } else {
                    info!("realtime guard watching {}", path.display());
                }
            }
        }

        let max_bytes = config.max_file_bytes;
        let send_toasts = config.send_toasts;
        tokio::spawn(async move {
            while let Some(path) = path_rx.recv().await {
                if let Ok(meta) = std::fs::metadata(&path) {
                    if meta.len() > max_bytes {
                        continue;
                    }
                } else {
                    continue;
                }
                let eng = Arc::clone(&engine);
                let scan_path = path.clone();
                if let Ok(Ok(finding)) =
                    tokio::task::spawn_blocking(move || eng.scan_file(&scan_path)).await
                {
                    if finding.is_threat() {
                        if send_toasts {
                            emit_threat_toast(&finding);
                        }
                        let _ = findings_tx.try_send(finding);
                    }
                }
            }
        });

        Ok(Self {
            _watcher: watcher,
            findings_rx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_partial_browser_downloads() {
        assert!(should_ignore_temp_download(Path::new("installer.exe.crdownload")));
        assert!(should_ignore_temp_download(Path::new("archive.zip.part")));
        assert!(!should_ignore_temp_download(Path::new("installer.exe")));
    }
}

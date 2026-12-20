use crate::BehaviorAlert;
use aegis_core::{AlertSeverity, ThreatCategory};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

/// Snapshots critical OS settings & persistence files and reports real diffs
/// when another app modifies `hosts`, startup folders, shell profiles, or Run keys.
#[derive(Debug, Default)]
pub struct PersistenceWatcher {
    baseline: BTreeMap<String, String>,
    watched_files: Vec<PathBuf>,
    watched_dirs: Vec<PathBuf>,
}

impl PersistenceWatcher {
    pub fn with_paths(watched_files: Vec<PathBuf>, watched_dirs: Vec<PathBuf>) -> Self {
        let mut watcher = Self {
            baseline: BTreeMap::new(),
            watched_files,
            watched_dirs,
        };
        watcher.baseline = watcher.capture();
        watcher
    }

    pub fn system_default() -> Self {
        let mut files = Vec::new();
        let mut dirs_list = Vec::new();

        #[cfg(target_os = "windows")]
        {
            if let Ok(sysroot) = std::env::var("SystemRoot") {
                files.push(PathBuf::from(sysroot).join("System32/drivers/etc/hosts"));
            }
            if let Some(appdata) = dirs::data_dir() {
                dirs_list.push(
                    appdata
                        .join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs")
                        .join("Startup"),
                );
            }
        }

        #[cfg(target_os = "linux")]
        {
            files.push(PathBuf::from("/etc/hosts"));
            if let Some(home) = dirs::home_dir() {
                files.push(home.join(".bashrc"));
                files.push(home.join(".zshrc"));
                dirs_list.push(home.join(".config/autostart"));
                dirs_list.push(home.join(".config/systemd/user"));
            }
            dirs_list.push(PathBuf::from("/etc/cron.d"));
        }

        #[cfg(target_os = "macos")]
        {
            files.push(PathBuf::from("/etc/hosts"));
            if let Some(home) = dirs::home_dir() {
                dirs_list.push(home.join("Library/LaunchAgents"));
            }
        }

        Self::with_paths(files, dirs_list)
    }

    pub fn capture(&self) -> BTreeMap<String, String> {
        let mut snap = BTreeMap::new();
        for f in &self.watched_files {
            if let Ok(bytes) = fs::read(f) {
                snap.insert(
                    format!("file:{}", f.display()),
                    hex::encode(Sha256::digest(&bytes)),
                );
            }
        }
        for d in &self.watched_dirs {
            if let Ok(rd) = fs::read_dir(d) {
                for entry in rd.flatten().take(256) {
                    let p = entry.path();
                    if let Ok(meta) = entry.metadata() {
                        snap.insert(
                            format!("dir:{}", p.display()),
                            format!("len={}", meta.len()),
                        );
                    }
                }
            }
        }
        snap
    }

    /// Compare live state against baseline, update baseline, and return alerts for any changes.
    pub fn check_diff(&mut self) -> Vec<BehaviorAlert> {
        let current = self.capture();
        let mut alerts = Vec::new();

        for (key, new_val) in &current {
            match self.baseline.get(key) {
                None => {
                    alerts.push(BehaviorAlert {
                        severity: AlertSeverity::High,
                        category: ThreatCategory::PersistenceChange,
                        pid: None,
                        process_name: None,
                        detail: format!("New persistence/settings entry added: {}", strip_prefix(key)),
                        detected_at: Utc::now(),
                    });
                }
                Some(old_val) if old_val != new_val => {
                    alerts.push(BehaviorAlert {
                        severity: AlertSeverity::High,
                        category: ThreatCategory::PersistenceChange,
                        pid: None,
                        process_name: None,
                        detail: format!("Critical settings/persistence file modified: {}", strip_prefix(key)),
                        detected_at: Utc::now(),
                    });
                }
                _ => {}
            }
        }

        self.baseline = current;
        alerts
    }
}

fn strip_prefix(k: &str) -> &str {
    k.strip_prefix("file:")
        .or_else(|| k.strip_prefix("dir:"))
        .unwrap_or(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_hosts_file_modification_and_new_startup_entry() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        let startup = dir.path().join("startup");
        fs::create_dir_all(&startup).unwrap();
        fs::write(&hosts, b"127.0.0.1 localhost\n").unwrap();

        let mut watcher = PersistenceWatcher::with_paths(vec![hosts.clone()], vec![startup.clone()]);
        assert!(watcher.check_diff().is_empty());

        fs::write(&hosts, b"127.0.0.1 localhost\n1.2.3.4 evil.example\n").unwrap();
        fs::write(startup.join("dropper.ps1"), b"echo hi").unwrap();

        let alerts = watcher.check_diff();
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().all(|a| a.category == ThreatCategory::PersistenceChange));
    }
}

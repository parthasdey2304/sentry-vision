use aegis_core::CleanerCategorySummary;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct CleanerCategorySpec {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub paths: Vec<PathBuf>,
    pub safe_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanResult {
    pub removed_files: u64,
    pub reclaimed_bytes: u64,
    pub skipped_in_use: u64,
    pub dry_run: bool,
}

/// Discover OS-specific safe junk/cache targets (modeled after BleachBit safe rules).
pub fn default_categories() -> Vec<CleanerCategorySpec> {
    let mut categories = Vec::new();

    // User Temp directory (cross-platform)
    let temp = std::env::temp_dir();
    categories.push(CleanerCategorySpec {
        id: "user_temp",
        label: "User Temp Files",
        description: "Temporary installer leftovers and scratch files in user TEMP",
        paths: vec![temp],
        safe_default: true,
    });

    #[cfg(target_os = "windows")]
    {
        let mut crash_paths = Vec::new();
        let mut browser_paths = Vec::new();
        let mut win_temp = Vec::new();
        if let Ok(win_dir) = std::env::var("SystemRoot") {
            win_temp.push(PathBuf::from(&win_dir).join("Temp"));
        }
        if let Some(local) = dirs::data_local_dir() {
            crash_paths.push(local.join("CrashDumps"));
            browser_paths.push(local.join("Google/Chrome/User Data/Default/Cache/Cache_Data"));
            browser_paths.push(local.join("Microsoft/Edge/User Data/Default/Cache/Cache_Data"));
            browser_paths.push(local.join("BraveSoftware/Brave-Browser/User Data/Default/Cache/Cache_Data"));
            let ff_profiles = local.join("Mozilla/Firefox/Profiles");
            if let Ok(rd) = fs::read_dir(&ff_profiles) {
                for entry in rd.flatten() {
                    browser_paths.push(entry.path().join("cache2/entries"));
                }
            }
        }
        let mut win_update_paths = Vec::new();
        if let Ok(win_dir) = std::env::var("SystemRoot") {
            win_update_paths.push(PathBuf::from(&win_dir).join("SoftwareDistribution/Download"));
        }
        categories.push(CleanerCategorySpec {
            id: "windows_update_cache",
            label: "Windows Update Download Cache",
            description: "Old downloaded update installers (requires Admin to purge)",
            paths: win_update_paths,
            safe_default: false,
        });
        categories.push(CleanerCategorySpec {
            id: "windows_temp",
            label: "Windows System Temp",
            description: "Stale files in %SystemRoot%\\Temp",
            paths: win_temp,
            safe_default: true,
        });
        categories.push(CleanerCategorySpec {
            id: "crash_dumps",
            label: "Crash Dumps",
            description: "Application crash minidumps in LocalAppData\\CrashDumps",
            paths: crash_paths,
            safe_default: true,
        });
        categories.push(CleanerCategorySpec {
            id: "browser_cache",
            label: "Browser Cache",
            description: "Disk caches for Chrome, Edge, and Brave (keeps passwords & logins)",
            paths: browser_paths,
            safe_default: true,
        });
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(cache) = dirs::cache_dir() {
            categories.push(CleanerCategorySpec {
                id: "thumbnails_cache",
                label: "Thumbnails & App Cache",
                description: "Desktop thumbnails and transient user caches in ~/.cache",
                paths: vec![cache.join("thumbnails")],
                safe_default: true,
            });
            categories.push(CleanerCategorySpec {
                id: "browser_cache",
                label: "Browser Cache",
                description: "Chrome/Chromium/Brave/Firefox HTTP cache directories",
                paths: {
                    let mut p = vec![
                        cache.join("google-chrome/Default/Cache"),
                        cache.join("chromium/Default/Cache"),
                        cache.join("BraveSoftware/Brave-Browser/Default/Cache"),
                    ];
                    if let Ok(rd) = fs::read_dir(cache.join("mozilla/firefox")) {
                        for entry in rd.flatten() {
                            p.push(entry.path().join("cache2/entries"));
                        }
                    }
                    p
                },
                safe_default: true,
            });
            if let Some(data) = dirs::data_local_dir() {
                categories.push(CleanerCategorySpec {
                    id: "linux_trash",
                    label: "Trash Files",
                    description: "Deleted files waiting in ~/.local/share/Trash/files",
                    paths: vec![data.join("Trash/files")],
                    safe_default: false,
                });
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            categories.push(CleanerCategorySpec {
                id: "user_caches",
                label: "macOS User Caches",
                description: "Non-essential caches in ~/Library/Caches",
                paths: vec![home.join("Library/Caches/Google/Chrome/Default/Cache")],
                safe_default: true,
            });
            categories.push(CleanerCategorySpec {
                id: "crash_logs",
                label: "Diagnostic Crash Reports",
                description: "Old app crash reports in ~/Library/Logs/DiagnosticReports",
                paths: vec![home.join("Library/Logs/DiagnosticReports")],
                safe_default: true,
            });
        }
    }

    categories
}

pub fn analyze_categories(categories: &[CleanerCategorySpec]) -> Vec<CleanerCategorySummary> {
    categories
        .iter()
        .map(|cat| {
            let (file_count, reclaimable_bytes) = measure_paths(&cat.paths);
            CleanerCategorySummary {
                id: cat.id.to_string(),
                label: cat.label.to_string(),
                description: cat.description.to_string(),
                file_count,
                reclaimable_bytes,
                safe_default: cat.safe_default,
            }
        })
        .collect()
}

fn measure_paths(paths: &[PathBuf]) -> (u64, u64) {
    let mut count = 0u64;
    let mut bytes = 0u64;
    for root in paths {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .max_depth(6)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if entry.file_type().is_file() {
                if let Ok(meta) = entry.metadata() {
                    count += 1;
                    bytes += meta.len();
                }
            }
        }
    }
    (count, bytes)
}

/// Safely clean files within the specified category paths (skipping locked/in-use files).
pub fn clean_paths(paths: &[PathBuf], dry_run: bool) -> CleanResult {
    let mut removed_files = 0u64;
    let mut reclaimed_bytes = 0u64;
    let mut skipped_in_use = 0u64;

    for root in paths {
        if !root.exists() {
            continue;
        }
        // Only delete entries inside `root`, never `root` itself.
        for entry in WalkDir::new(root)
            .follow_links(false)
            .max_depth(6)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if dry_run {
                removed_files += 1;
                reclaimed_bytes += size;
                continue;
            }
            if try_remove_file(entry.path()) {
                removed_files += 1;
                reclaimed_bytes += size;
            } else {
                skipped_in_use += 1;
            }
        }
    }

    CleanResult {
        removed_files,
        reclaimed_bytes,
        skipped_in_use,
        dry_run,
    }
}

fn try_remove_file(path: &Path) -> bool {
    fs::remove_file(path).is_ok()
}

pub fn clean_selected_categories(selected_ids: &[String], dry_run: bool) -> CleanResult {
    let categories = default_categories();
    let targets: Vec<PathBuf> = categories
        .into_iter()
        .filter(|c| selected_ids.iter().any(|id| id == c.id))
        .flat_map(|c| c.paths)
        .collect();
    clean_paths(&targets, dry_run)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_preserves_files_and_real_clean_removes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("junk.tmp");
        fs::write(&file, vec![0u8; 2048]).unwrap();

        let dry = clean_paths(&[dir.path().to_path_buf()], true);
        assert_eq!(dry.removed_files, 1);
        assert_eq!(dry.reclaimed_bytes, 2048);
        assert!(file.exists());

        let real = clean_paths(&[dir.path().to_path_buf()], false);
        assert_eq!(real.removed_files, 1);
        assert!(!file.exists());
    }
}

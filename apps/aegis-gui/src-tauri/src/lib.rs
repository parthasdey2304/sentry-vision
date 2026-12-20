use aegis_cleaner::{analyze_categories, clean_selected_categories, default_categories, CleanResult};
use aegis_core::{
    AegisPaths, CleanerCategorySummary, PersistenceEntry, PortEntry, QuarantineRecord, ScanFinding,
    ShieldStatus,
};
use aegis_netguard::{kill_process, list_persistence_entries, list_ports_and_alerts};
use aegis_quarantine::QuarantineVault;
use aegis_signatures::ScanEngine;
use std::path::PathBuf;
use sysinfo::{get_current_pid, Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager, WindowEvent,
};

const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024 * 1024;

#[tauri::command]
fn get_status() -> ShieldStatus {
    let paths = AegisPaths::discover();
    let engine = ScanEngine::from_hash_db_path(&paths.hash_db_path)
        .unwrap_or_else(|_| ScanEngine::default());
    let quarantined_count = QuarantineVault::open(paths.quarantine_dir)
        .and_then(|v| v.list())
        .map(|l| l.len())
        .unwrap_or(0);

    let rss_mb = get_current_pid()
        .ok()
        .map(|pid| {
            let mut sys = System::new();
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[Pid::from_u32(pid.as_u32())]),
                true,
                ProcessRefreshKind::nothing().with_memory(),
            );
            sys.process(pid)
                .map(|p| p.memory() as f64 / (1024.0 * 1024.0))
                .unwrap_or(0.0)
        })
        .unwrap_or(0.0);

    ShieldStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        daemon_running: true,
        rss_mb: (rss_mb * 10.0).round() / 10.0,
        uptime_secs: 0,
        realtime_guard: true,
        ransomware_shield: true,
        netguard_active: true,
        webcam_alert: true,
        total_scans: 0,
        threats_blocked: 0,
        quarantined_count,
        signature_count: engine.signature_count(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
    }
}

#[tauri::command]
fn scan_path(path: String) -> Vec<ScanFinding> {
    let paths = AegisPaths::discover();
    let engine = ScanEngine::from_hash_db_path(&paths.hash_db_path)
        .unwrap_or_else(|_| ScanEngine::default());
    engine
        .scan_path(&PathBuf::from(path), MAX_SCAN_FILE_BYTES)
        .threats
}

#[tauri::command]
fn list_ports() -> Vec<PortEntry> {
    list_ports_and_alerts()
}

#[tauri::command]
fn kill_pid(pid: u32) -> Result<(), String> {
    kill_process(pid)
}

#[tauri::command]
fn analyze_cleaner() -> Vec<CleanerCategorySummary> {
    let cats = default_categories();
    analyze_categories(&cats)
}

#[tauri::command]
fn run_cleaner(selected_ids: Vec<String>, dry_run: bool) -> CleanResult {
    clean_selected_categories(&selected_ids, dry_run)
}

#[tauri::command]
fn list_quarantine() -> Result<Vec<QuarantineRecord>, String> {
    let paths = AegisPaths::discover();
    QuarantineVault::open(paths.quarantine_dir)
        .and_then(|v| v.list())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_quarantine(id: String) -> Result<String, String> {
    let paths = AegisPaths::discover();
    QuarantineVault::open(paths.quarantine_dir)
        .and_then(|v| v.restore(&id, None))
        .map(|p| p.display().to_string())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn shred_quarantine(id: String) -> Result<(), String> {
    let paths = AegisPaths::discover();
    QuarantineVault::open(paths.quarantine_dir)
        .and_then(|v| v.shred(&id))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_persistence() -> Vec<PersistenceEntry> {
    list_persistence_entries()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Open AegisRust", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        // Minimize to tray instead of keeping heavy WebView state visible on close.
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            scan_path,
            list_ports,
            kill_pid,
            analyze_cleaner,
            run_cleaner,
            list_quarantine,
            restore_quarantine,
            shred_quarantine,
            list_persistence,
        ])
        .run(tauri::generate_context!())
        .expect("error while running AegisRust desktop app");
}

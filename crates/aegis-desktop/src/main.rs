#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod blocker;
mod gemini;
mod icons;
mod theme;
mod tray;

use aegis_cleaner::{
    analyze_categories, clean_selected_categories, default_categories, CleanResult,
};
use aegis_core::{
    disable_autostart, enable_autostart, ensure_daemon_running, is_autostart_enabled,
    AegisConfig, AegisPaths, AlertAction, AlertSeverity, CleanerCategorySummary, PersistenceEntry,
    PortEntry, QuarantineRecord, ScanFinding, ScanReport, SecurityAlertEvent,
};
use aegis_edr::{
    check_canaries, deploy_canaries, detect_suspicious_process_trees, CanaryRecord,
    PersistenceWatcher,
};
use aegis_netguard::{
    block_app_outbound, detect_sniffers, kill_process, list_persistence_entries,
    list_ports_and_alerts, unblock_app_outbound,
};
use aegis_quarantine::QuarantineVault;
use aegis_realtime::{has_mark_of_the_web, RealtimeConfig, RealtimeGuard};
use aegis_signatures::ScanEngine;
use chrono::{DateTime, Local, Utc};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, ScrollArea, Stroke, Vec2};
use gemini::{ask_gemini, GeminiReply, GeminiTurn};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{get_current_pid, Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use theme::*;
use tray::{SystemTray, TrayAction, TrayStatus};

const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024 * 1024;
const SINGLE_INSTANCE_ADDR: &str = "127.0.0.1:47321";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Protection,
    Storage,
    Apps,
    AiTools,
    Restore,
    Agents,
    Settings,
    Feedback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtectionSubTab {
    Shields,
    Scanner,
}

#[derive(Clone)]
struct IdsEvent {
    at: DateTime<Local>,
    severity: AlertSeverity,
    source: String,
    message: String,
}

#[derive(Clone)]
struct ChatMessage {
    is_user: bool,
    text: String,
}

#[derive(Clone)]
enum PendingConfirm {
    KillPid { pid: u32, process: String },
    ShredQuarantine { id: String, original_name: String },
    CleanCategories { ids: Vec<String>, bytes: u64 },
}

struct ActivePopup {
    event: SecurityAlertEvent,
    opened_at: Instant,
    countdown_secs: u64,
    suspended_pid: Option<u32>,
}

struct SystemTelemetry {
    rss_mb: f64,
    mem_usage_pct: u32,
    disk_label: String,
    disk_used_gb: f64,
    disk_total_gb: f64,
}

enum BgMessage {
    ScanDone(ScanReport),
    CleanerDone(Vec<CleanerCategorySummary>),
    BoostDone(CleanResult),
    PortsDone(Vec<PortEntry>),
    VaultPersistenceDone(Vec<QuarantineRecord>, Vec<PersistenceEntry>),
    GeminiDone(GeminiReply),
    IdsAlert(IdsEvent),
    PopupAlert(SecurityAlertEvent),
    TrayActionMsg(TrayAction),
    WakeWindow,
}

struct AegisApp {
    tab: Tab,
    protection_sub: ProtectionSubTab,
    paths: AegisPaths,
    config_path: PathBuf,
    config: AegisConfig,
    engine: Arc<ScanEngine>,
    bg_rx: Receiver<BgMessage>,
    bg_tx: Sender<BgMessage>,
    _rt_runtime: Option<tokio::runtime::Runtime>,
    ids_events: Arc<Mutex<Vec<IdsEvent>>>,
    unread_alerts: usize,
    realtime_flag: Arc<AtomicBool>,
    pending_confirm: Option<PendingConfirm>,
    active_popup: Option<ActivePopup>,
    tray: Option<SystemTray>,
    allow_exit: bool,
    paused_until: Option<Instant>,
    autostart_active: bool,
    trusted_input: String,
    activity_filter: Option<AlertSeverity>,
    telemetry: SystemTelemetry,
    last_rss_poll: Instant,
    last_ids_poll: Instant,
    toast: Option<(String, Color32, Instant)>,

    // Boost / Health check state
    boosting: bool,
    last_health_check: Option<DateTime<Local>>,

    // Scanner state
    scan_path_input: String,
    scanning: bool,
    last_report: Option<ScanReport>,
    findings: Vec<ScanFinding>,

    // Network Guard / Apps state
    ports: Vec<PortEntry>,
    port_filter: String,
    suspicious_only: bool,
    loading_ports: bool,

    // Cleaner / Storage state
    cleaner_cats: Vec<CleanerCategorySummary>,
    selected_cats: HashSet<String>,
    analyzing_cleaner: bool,
    last_clean_result: Option<CleanResult>,

    // Restore (Vault & Startup) state
    quarantine: Vec<QuarantineRecord>,
    persistence: Vec<PersistenceEntry>,
    loading_vault: bool,

    // AI Tools state
    chat: Vec<ChatMessage>,
    chat_input: String,
    gemini_busy: bool,
    offline_notice: Option<String>,
}

impl AegisApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        start_minimized: bool,
        start_tab: Option<(Tab, Option<ProtectionSubTab>)>,
    ) -> Self {
        apply_pc_manager_theme(&cc.egui_ctx);

        let paths = AegisPaths::discover();
        let _ = paths.ensure_dirs();
        let config_path = paths.data_dir.join("config.json");
        let config = AegisConfig::load_or_default(&config_path);
        let realtime_flag = Arc::new(AtomicBool::new(config.realtime_guard));
        let engine = Arc::new(
            ScanEngine::from_hash_db_path(&paths.hash_db_path)
                .unwrap_or_else(|_| ScanEngine::default()),
        );

        let _ = ensure_daemon_running();
        let (bg_tx, bg_rx) = channel::<BgMessage>();

        // Single-instance wake listener: forces the Win32 window visible & focused directly from
        // this background thread so it works even when eframe's update() is paused while hidden.
        let wake_tx = bg_tx.clone();
        let wake_ctx = cc.egui_ctx.clone();
        if let Ok(listener) = TcpListener::bind(SINGLE_INSTANCE_ADDR) {
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut s = stream;
                    let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                    let mut buf = [0u8; 16];
                    if s.read(&mut buf).is_ok() {
                        force_show_app_window(&wake_ctx);
                        let _ = wake_tx.send(BgMessage::WakeWindow);
                    }
                }
            });
        }

        // Dedicated background tray event pump (left-click, double-click & menu items).
        // Runs independently of eframe::App::update() so closing to tray can never freeze the tray.
        let tray_tx = bg_tx.clone();
        let tray_ctx = cc.egui_ctx.clone();
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_millis(80));
                if let Some(action) = tray::poll_global_action() {
                    match action {
                        TrayAction::OpenDashboard | TrayAction::ScanDownloads => {
                            force_show_app_window(&tray_ctx);
                            let _ = tray_tx.send(BgMessage::TrayActionMsg(action));
                        }
                        TrayAction::TogglePause15m | TrayAction::ToggleSilentMode => {
                            let _ = tray_tx.send(BgMessage::TrayActionMsg(action));
                            tray_ctx.request_repaint();
                        }
                        TrayAction::Quit => {
                            let _ = tray_tx.send(BgMessage::TrayActionMsg(TrayAction::Quit));
                            force_show_app_window(&tray_ctx);
                            thread::sleep(Duration::from_millis(600));
                            std::process::exit(0);
                        }
                    }
                }
            }
        });

        let ids_events = Arc::new(Mutex::new(vec![IdsEvent {
            at: Local::now(),
            severity: AlertSeverity::Info,
            source: "IDS Engine".to_string(),
            message: format!(
                "Real-time protection initialized ({} signatures loaded).",
                engine.signature_count()
            ),
        }]));

        // Background Tokio runtime solely for OS-native ~/Downloads, Desktop & Startup watcher.
        let rt_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .ok();

        if let Some(rt) = &rt_runtime {
            let eng = Arc::clone(&engine);
            let tx = bg_tx.clone();
            let rt_flag = Arc::clone(&realtime_flag);
            let silent = config.gaming_silent_mode;
            rt.spawn(async move {
                let mut cfg = RealtimeConfig::default();
                cfg.send_toasts = !silent;
                if let Ok(mut guard) = RealtimeGuard::start(cfg, eng) {
                    while let Some(finding) = guard.findings_rx.recv().await {
                        if !rt_flag.load(Ordering::Relaxed) {
                            continue;
                        }
                        let motw = if has_mark_of_the_web(&finding.path) {
                            " [Mark-of-the-Web]"
                        } else {
                            ""
                        };
                        let summary = format!(
                            "Flagged {}{motw} (entropy {:.2}, rules: {:?})",
                            finding.path.display(),
                            finding.entropy,
                            finding.matched_rules
                        );
                        let _ = tx.send(BgMessage::IdsAlert(IdsEvent {
                            at: Local::now(),
                            severity: finding.severity,
                            source: "Download Guard".to_string(),
                            message: summary.clone(),
                        }));
                        if matches!(finding.severity, AlertSeverity::High | AlertSeverity::Critical) {
                            let _ = tx.send(BgMessage::PopupAlert(SecurityAlertEvent {
                                id: format!("dl-{}", Utc::now().timestamp_millis()),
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
                                action_attempted: format!(
                                    "Suspicious file written to disk{motw}"
                                ),
                                summary,
                                timestamp: finding.scanned_at,
                            }));
                        }
                    }
                }
            });
        }

        // Background persistence & ransomware canary watcher thread (lightweight 15s poll).
        let canary_dirs: Vec<PathBuf> = [dirs::document_dir(), dirs::desktop_dir()]
            .into_iter()
            .flatten()
            .collect();
        let canaries: Vec<CanaryRecord> = if config.ransomware_shield {
            deploy_canaries(&canary_dirs)
        } else {
            Vec::new()
        };
        let pers_tx = bg_tx.clone();
        let edr_on = config.edr_guard;
        let pers_on = config.persistence_guard;
        thread::spawn(move || {
            let mut watcher = PersistenceWatcher::system_default();
            loop {
                thread::sleep(Duration::from_secs(15));
                if pers_on {
                    for alert in watcher.check_diff() {
                        let _ = pers_tx.send(BgMessage::IdsAlert(IdsEvent {
                            at: Local::now(),
                            severity: alert.severity,
                            source: "Persistence Guard".to_string(),
                            message: alert.detail.clone(),
                        }));
                        if matches!(alert.severity, AlertSeverity::High | AlertSeverity::Critical) {
                            let _ = pers_tx.send(BgMessage::PopupAlert(SecurityAlertEvent {
                                id: format!("pers-{}", Utc::now().timestamp_millis()),
                                severity: alert.severity,
                                category: alert.category,
                                source: "Persistence Guard".to_string(),
                                app_name: None,
                                pid: None,
                                file_path: None,
                                remote_endpoint: None,
                                action_attempted: "OS startup/hosts setting modified".to_string(),
                                summary: alert.detail,
                                timestamp: alert.detected_at,
                            }));
                        }
                    }
                }
                if !canaries.is_empty() {
                    for alert in check_canaries(&canaries) {
                        let _ = pers_tx.send(BgMessage::IdsAlert(IdsEvent {
                            at: Local::now(),
                            severity: alert.severity,
                            source: "Ransomware Canary".to_string(),
                            message: alert.detail.clone(),
                        }));
                        let _ = pers_tx.send(BgMessage::PopupAlert(SecurityAlertEvent {
                            id: format!("can-{}", Utc::now().timestamp_millis()),
                            severity: AlertSeverity::Critical,
                            category: alert.category,
                            source: "Ransomware Canary".to_string(),
                            app_name: None,
                            pid: None,
                            file_path: None,
                            remote_endpoint: None,
                            action_attempted: "Ransomware decoy canary file modified/deleted"
                                .to_string(),
                            summary: alert.detail,
                            timestamp: alert.detected_at,
                        }));
                    }
                }
                if edr_on {
                    for ev in detect_suspicious_process_trees() {
                        let _ = pers_tx.send(BgMessage::IdsAlert(IdsEvent {
                            at: Local::now(),
                            severity: ev.severity,
                            source: "EDR Process Tree".to_string(),
                            message: ev.detail.clone(),
                        }));
                        if matches!(ev.severity, AlertSeverity::High | AlertSeverity::Critical) {
                            let _ = pers_tx.send(BgMessage::PopupAlert(SecurityAlertEvent {
                                id: format!("edr-{}", Utc::now().timestamp_millis()),
                                severity: ev.severity,
                                category: ev.category,
                                source: "EDR Process Tree".to_string(),
                                app_name: ev.process_name,
                                pid: ev.pid,
                                file_path: None,
                                remote_endpoint: None,
                                action_attempted: "Suspicious parent->child execution".to_string(),
                                summary: ev.detail,
                                timestamp: ev.detected_at,
                            }));
                        }
                    }
                }
            }
        });

        // Background active process LOLBin / ransomware command-line blocker (cached sysinfo, 3s poll).
        let guard_tx = bg_tx.clone();
        let guard_ctx = cc.egui_ctx.clone();
        let guard_trusted = Arc::new(Mutex::new(config.trusted_apps.clone()));
        let guard_trusted_bg = Arc::clone(&guard_trusted);
        let guard_active = Arc::clone(&realtime_flag);
        thread::spawn(move || {
            let mut proc_guard = blocker::ActiveProcessGuard::new();
            loop {
                thread::sleep(Duration::from_secs(3));
                if !guard_active.load(Ordering::Relaxed) {
                    continue;
                }
                let trusted = guard_trusted_bg
                    .lock()
                    .map(|l| l.clone())
                    .unwrap_or_default();
                for ev in proc_guard.scan_once(&trusted) {
                    let _ = guard_tx.send(BgMessage::IdsAlert(IdsEvent {
                        at: Local::now(),
                        severity: ev.severity,
                        source: ev.source.clone(),
                        message: format!("{} — {}", ev.action_attempted, ev.summary),
                    }));
                    let _ = guard_tx.send(BgMessage::PopupAlert(ev));
                    force_show_app_window(&guard_ctx);
                }
            }
        });

        let default_scan = paths
            .downloads_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| std::env::temp_dir().display().to_string());

        let tray = SystemTray::new();
        let _ = start_minimized;

        let (initial_tab, initial_sub) = match start_tab {
            Some((t, sub)) => (t, sub.unwrap_or(ProtectionSubTab::Shields)),
            None => (Tab::Home, ProtectionSubTab::Shields),
        };

        let autostart_active = is_autostart_enabled();
        let mut app = Self {
            tab: initial_tab,
            protection_sub: initial_sub,
            paths,
            config_path,
            config,
            engine,
            bg_rx,
            bg_tx,
            _rt_runtime: rt_runtime,
            ids_events,
            unread_alerts: 0,
            realtime_flag,
            pending_confirm: None,
            active_popup: None,
            tray,
            allow_exit: false,
            paused_until: None,
            autostart_active,
            trusted_input: String::new(),
            activity_filter: None,
            telemetry: collect_telemetry(),
            last_rss_poll: Instant::now(),
            last_ids_poll: Instant::now() - Duration::from_secs(10),
            toast: None,
            boosting: false,
            last_health_check: None,
            scan_path_input: default_scan,
            scanning: false,
            last_report: None,
            findings: Vec::new(),
            ports: Vec::new(),
            port_filter: String::new(),
            suspicious_only: false,
            loading_ports: false,
            cleaner_cats: Vec::new(),
            selected_cats: HashSet::new(),
            analyzing_cleaner: false,
            last_clean_result: None,
            quarantine: Vec::new(),
            persistence: Vec::new(),
            loading_vault: false,
            chat: vec![ChatMessage {
                is_user: false,
                text: "I am the AegisRust AI Security Assistant powered by Google Gemini. Add your Gemini API key in Settings (or set GEMINI_API_KEY) for live multi-turn security chat with real system context. Without internet, I will let you know and local telemetry quick-checks still work offline.".to_string(),
            }],
            chat_input: String::new(),
            gemini_busy: false,
            offline_notice: None,
        };

        app.refresh_ports_async();
        app.analyze_cleaner_async();
        app.refresh_vault_and_persistence();
        app
    }

    fn persist_config(&self) {
        self.realtime_flag.store(
            self.config.realtime_guard && self.paused_until.is_none(),
            Ordering::Relaxed,
        );
        let _ = self.config.save(&self.config_path);
    }

    fn notify(&mut self, msg: impl Into<String>, color: Color32) {
        self.toast = Some((msg.into(), color, Instant::now()));
    }

    fn push_ids_event(&mut self, ev: IdsEvent) {
        if self.tab != Tab::Agents
            && matches!(ev.severity, AlertSeverity::High | AlertSeverity::Critical)
        {
            self.unread_alerts += 1;
        }
        if let Ok(mut list) = self.ids_events.lock() {
            list.insert(0, ev);
            list.truncate(150);
        }
    }

    fn effective_gemini_key(&self) -> String {
        self.config.effective_gemini_key().unwrap_or_default()
    }

    fn temp_reclaimable_bytes(&self) -> u64 {
        self.cleaner_cats
            .iter()
            .filter(|c| c.safe_default)
            .map(|c| c.reclaimable_bytes)
            .sum()
    }

    fn unique_app_count(&self) -> usize {
        let mut pids = HashSet::new();
        for p in &self.ports {
            if let Some(pid) = p.pid {
                pids.insert(pid);
            }
        }
        if pids.is_empty() {
            self.ports.len()
        } else {
            pids.len()
        }
    }

    fn build_system_context(&self) -> String {
        let susp_ports = self
            .ports
            .iter()
            .filter(|p| !p.suspicious_reasons.is_empty())
            .count();
        let reclaim: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
        let startup_names: Vec<String> = self
            .persistence
            .iter()
            .take(25)
            .map(|p| format!("[{}] {}", p.source, p.name))
            .collect();
        format!(
            "OS: {} ({})\nMemory usage: {}% (App RSS: {:.1} MB)\nDisk {}: {:.1}/{:.1} GB\nActive sockets: {} ({} suspicious)\nFlagged scan findings: {}\nQuarantined items: {}\nReclaimable junk: {}\nStartup items ({}): {}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            self.telemetry.mem_usage_pct,
            self.telemetry.rss_mb,
            self.telemetry.disk_label,
            self.telemetry.disk_used_gb,
            self.telemetry.disk_total_gb,
            self.ports.len(),
            susp_ports,
            self.findings.len(),
            self.quarantine.len(),
            format_bytes(reclaim),
            self.persistence.len(),
            startup_names.join(", ")
        )
    }

    fn trigger_boost(&mut self) {
        if self.boosting {
            return;
        }
        self.boosting = true;
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            // Safe temp categories only — never wipes browser logins or requires Admin.
            let ids = vec![
                "user_temp".to_string(),
                "windows_temp".to_string(),
                "crash_dumps".to_string(),
            ];
            let res = clean_selected_categories(&ids, false);
            let _ = tx.send(BgMessage::BoostDone(res));
        });
    }

    fn send_to_gemini(&mut self, question: String) {
        if self.gemini_busy {
            return;
        }
        self.chat.push(ChatMessage {
            is_user: true,
            text: question,
        });
        self.offline_notice = None;
        let key = self.effective_gemini_key();
        if key.is_empty() {
            let reply = self.answer_assistant(
                self.chat.last().map(|m| m.text.as_str()).unwrap_or(""),
            );
            self.chat.push(ChatMessage {
                is_user: false,
                text: format!(
                    "[Local telemetry mode — add a Gemini API key in Settings for live Gemini chat]\n\n{reply}"
                ),
            });
            return;
        }
        self.gemini_busy = true;
        let model = self.config.gemini_model.clone();
        let ctx = self.build_system_context();
        let history: Vec<GeminiTurn> = self
            .chat
            .iter()
            .skip(1)
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|m| GeminiTurn {
                is_user: m.is_user,
                text: m.text.clone(),
            })
            .collect();
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let reply = ask_gemini(&key, &model, &ctx, &history);
            let _ = tx.send(BgMessage::GeminiDone(reply));
        });
    }

    fn handle_popup_decision(
        &mut self,
        ctx: &egui::Context,
        event: SecurityAlertEvent,
        action: AlertAction,
        suspended_pid: Option<u32>,
    ) {
        self.active_popup = None;
        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(egui::WindowLevel::Normal));
        let silent = self.config.gaming_silent_mode;
        match action {
            AlertAction::BlockAndKill => {
                if let Some(pid) = event.pid.or(suspended_pid) {
                    match kill_process(pid) {
                        Ok(()) => {
                            let msg = format!("Blocked & terminated PID {pid}.");
                            self.notify(msg.clone(), GREEN);
                            blocker::send_os_toast("AegisRust Blocked a Threat", &msg, silent);
                        }
                        Err(e) => self.notify(format!("Kill failed: {e}"), RED),
                    }
                } else {
                    self.notify("Alert blocked.", GREEN);
                    blocker::send_os_toast("AegisRust Blocked Alert", &event.action_attempted, silent);
                }
            }
            AlertAction::QuarantineFile => {
                if let Some(pid) = event.pid.or(suspended_pid) {
                    let _ = kill_process(pid);
                }
                if let Some(path) = event.file_path {
                    match QuarantineVault::open(self.paths.quarantine_dir.clone())
                        .and_then(|v| v.quarantine_file(&path, event.summary, event.category))
                    {
                        Ok(_) => {
                            self.notify("Encrypted & quarantined flagged file.", GREEN);
                            blocker::send_os_toast(
                                "File Quarantined",
                                &format!("Isolated {} in AES-256-GCM vault.", path.display()),
                                silent,
                            );
                            self.refresh_vault_and_persistence();
                        }
                        Err(e) => self.notify(format!("Quarantine failed: {e}"), RED),
                    }
                }
            }
            AlertAction::AllowOnce => {
                if let Some(pid) = suspended_pid {
                    let _ = blocker::resume_process(pid);
                }
                self.notify("Allowed once and resumed.", AMBER);
            }
            AlertAction::TrustApp => {
                if let Some(pid) = suspended_pid {
                    let _ = blocker::resume_process(pid);
                }
                if let Some(name) = event.app_name {
                    if !self.config.trusted_apps.contains(&name) {
                        self.config.trusted_apps.push(name.clone());
                        self.persist_config();
                    }
                    self.notify(format!("Added '{name}' to trusted apps & resumed."), GREEN);
                }
            }
        }
    }

    fn handle_tray_action(&mut self, ctx: &egui::Context, action: TrayAction) {
        match action {
            TrayAction::OpenDashboard => {
                force_show_app_window(ctx);
            }
            TrayAction::ScanDownloads => {
                force_show_app_window(ctx);
                self.tab = Tab::Protection;
                self.protection_sub = ProtectionSubTab::Scanner;
                if let Some(dl) = self.paths.downloads_dir.clone() {
                    self.start_scan(dl);
                }
            }
            TrayAction::TogglePause15m => {
                if self.paused_until.is_some() {
                    self.paused_until = None;
                    self.notify("Real-time shield resumed.", GREEN);
                } else {
                    self.paused_until = Some(Instant::now() + Duration::from_secs(15 * 60));
                    self.notify("Real-time shield paused for 15 minutes.", AMBER);
                }
                self.persist_config();
            }
            TrayAction::ToggleSilentMode => {
                self.config.gaming_silent_mode = !self.config.gaming_silent_mode;
                self.persist_config();
                self.notify(
                    if self.config.gaming_silent_mode {
                        "Gaming / Silent Mode ON."
                    } else {
                        "Gaming / Silent Mode OFF."
                    },
                    ACCENT,
                );
            }
            TrayAction::Quit => {
                self.allow_exit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        if let Some(until) = self.paused_until {
            if Instant::now() >= until {
                self.paused_until = None;
                self.persist_config();
                self.notify("Real-time shield auto-resumed.", GREEN);
            }
        }

        while let Ok(msg) = self.bg_rx.try_recv() {
            match msg {
                BgMessage::ScanDone(report) => {
                    let threats = report.threats.len();
                    self.findings = report.threats.clone();
                    self.last_report = Some(report);
                    self.last_health_check = Some(Local::now());
                    self.scanning = false;
                    if threats == 0 {
                        self.notify("Health check complete — zero threats detected.", GREEN);
                        blocker::send_os_toast(
                            "Health Check Complete",
                            "Zero threats detected on your PC.",
                            self.config.gaming_silent_mode,
                        );
                    } else {
                        let msg = format!("Scan flagged {threats} threat(s)!");
                        self.notify(msg.clone(), RED);
                        blocker::send_os_toast(
                            "AegisRust Threat Alert",
                            &format!("{msg} Open Protection to quarantine."),
                            false,
                        );
                        self.push_ids_event(IdsEvent {
                            at: Local::now(),
                            severity: AlertSeverity::High,
                            source: "On-Demand Scanner".to_string(),
                            message: format!(
                                "Scan detected {threats} suspicious/malicious file(s)."
                            ),
                        });
                    }
                }
                BgMessage::CleanerDone(cats) => {
                    if self.selected_cats.is_empty() {
                        for c in &cats {
                            if c.safe_default {
                                self.selected_cats.insert(c.id.clone());
                            }
                        }
                    }
                    self.cleaner_cats = cats;
                    self.analyzing_cleaner = false;
                }
                BgMessage::BoostDone(res) => {
                    self.boosting = false;
                    self.telemetry = collect_telemetry();
                    let msg = format!(
                        "Boosted! Freed {} ({} files) • Memory {}%",
                        format_bytes(res.reclaimed_bytes),
                        res.removed_files,
                        self.telemetry.mem_usage_pct
                    );
                    self.notify(msg.clone(), GREEN);
                    blocker::send_os_toast(
                        "AegisRust PC Boost",
                        &msg,
                        self.config.gaming_silent_mode,
                    );
                    self.push_ids_event(IdsEvent {
                        at: Local::now(),
                        severity: AlertSeverity::Info,
                        source: "PC Boost".to_string(),
                        message: format!(
                            "Cleared {} temporary files (skipped {} in-use). RAM: {}%.",
                            format_bytes(res.reclaimed_bytes),
                            res.skipped_in_use,
                            self.telemetry.mem_usage_pct
                        ),
                    });
                    self.analyze_cleaner_async();
                    self.refresh_ports_async();
                }
                BgMessage::PortsDone(entries) => {
                    let susp_count = entries
                        .iter()
                        .filter(|p| !p.suspicious_reasons.is_empty())
                        .count();
                    if susp_count > 0 {
                        self.push_ids_event(IdsEvent {
                            at: Local::now(),
                            severity: AlertSeverity::High,
                            source: "Network Guard".to_string(),
                            message: format!(
                                "{susp_count} suspicious socket(s) detected (C2 port or LOLBin cmdline)."
                            ),
                        });
                    }
                    self.ports = entries;
                    self.loading_ports = false;
                }
                BgMessage::VaultPersistenceDone(q, p) => {
                    self.quarantine = q;
                    self.persistence = p;
                    self.loading_vault = false;
                }
                BgMessage::GeminiDone(reply) => {
                    self.gemini_busy = false;
                    match reply {
                        GeminiReply::Success(text) => {
                            self.offline_notice = None;
                            self.chat.push(ChatMessage {
                                is_user: false,
                                text,
                            });
                        }
                        GeminiReply::NoInternet(msg) => {
                            self.offline_notice = Some(msg.clone());
                            self.chat.push(ChatMessage {
                                is_user: false,
                                text: msg,
                            });
                            self.notify("No internet connection — cannot reach Gemini AI.", RED);
                        }
                        GeminiReply::NoApiKey(msg) | GeminiReply::ApiError(msg) => {
                            self.chat.push(ChatMessage {
                                is_user: false,
                                text: msg,
                            });
                        }
                    }
                }
                BgMessage::IdsAlert(ev) => self.push_ids_event(ev),
                BgMessage::PopupAlert(ev) => {
                    if self.config.alert_sensitivity != "silent" && self.active_popup.is_none() {
                        if let Some(name) = &ev.app_name {
                            if self.config.trusted_apps.contains(name) {
                                continue;
                            }
                        }
                        // Actively freeze/suspend offending process right away (McAfee/Quick Heal style).
                        let suspended_pid = ev.pid.and_then(|pid| {
                            if blocker::suspend_process(pid).is_ok() {
                                Some(pid)
                            } else {
                                None
                            }
                        });
                        blocker::send_os_toast(
                            "AegisRust Stopped a Suspicious Action",
                            &format!(
                                "{}{}",
                                ev.action_attempted,
                                suspended_pid
                                    .map(|p| format!(" (PID {p} paused)"))
                                    .unwrap_or_default()
                            ),
                            false,
                        );
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                            egui::WindowLevel::AlwaysOnTop,
                        ));
                        ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                            egui::UserAttentionType::Critical,
                        ));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        self.active_popup = Some(ActivePopup {
                            event: ev,
                            opened_at: Instant::now(),
                            countdown_secs: 30,
                            suspended_pid,
                        });
                    }
                }
                BgMessage::TrayActionMsg(action) => self.handle_tray_action(ctx, action),
                BgMessage::WakeWindow => {
                    force_show_app_window(ctx);
                }
            }
        }

        let expired_event = self.active_popup.as_ref().and_then(|p| {
            if p.opened_at.elapsed().as_secs() >= p.countdown_secs {
                Some((p.event.clone(), p.suspended_pid))
            } else {
                None
            }
        });
        if let Some((ev, spid)) = expired_event {
            self.handle_popup_decision(ctx, ev, AlertAction::BlockAndKill, spid);
        }

        let active_threats = self.findings.len()
            + self
                .ports
                .iter()
                .filter(|p| !p.suspicious_reasons.is_empty())
                .count();
        if let Some(tray) = &mut self.tray {
            let status = if active_threats > 0 || self.active_popup.is_some() {
                TrayStatus::Threat
            } else if self.scanning || self.boosting {
                TrayStatus::Scanning
            } else if self.paused_until.is_some() || !self.config.realtime_guard {
                TrayStatus::Warning
            } else {
                TrayStatus::Protected
            };
            tray.set_status(status);
        }

        if self.last_rss_poll.elapsed() >= Duration::from_secs(3) {
            self.telemetry = collect_telemetry();
            self.last_rss_poll = Instant::now();
        }

        if self.config.netguard_active && self.last_ids_poll.elapsed() >= Duration::from_secs(10) {
            self.last_ids_poll = Instant::now();
            let tx = self.bg_tx.clone();
            thread::spawn(move || {
                for alert in detect_sniffers() {
                    let _ = tx.send(BgMessage::IdsAlert(IdsEvent {
                        at: Local::now(),
                        severity: AlertSeverity::Medium,
                        source: "Sniffer Detector".to_string(),
                        message: alert,
                    }));
                }
            });
        }

        if let Some((_, _, at)) = &self.toast {
            if at.elapsed() > Duration::from_secs(5) {
                self.toast = None;
            }
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context) {
        let mut jump: Option<(Tab, Option<ProtectionSubTab>)> = None;
        ctx.input(|i| {
            if i.modifiers.ctrl {
                if i.key_pressed(egui::Key::Num1) { jump = Some((Tab::Home, None)); }
                if i.key_pressed(egui::Key::Num2) { jump = Some((Tab::Protection, Some(ProtectionSubTab::Shields))); }
                if i.key_pressed(egui::Key::Num3) { jump = Some((Tab::Storage, None)); }
                if i.key_pressed(egui::Key::Num4) { jump = Some((Tab::Apps, None)); }
                if i.key_pressed(egui::Key::Num5) { jump = Some((Tab::AiTools, None)); }
                if i.key_pressed(egui::Key::Num6) { jump = Some((Tab::Restore, None)); }
                if i.key_pressed(egui::Key::Num7) { jump = Some((Tab::Agents, None)); }
                if i.key_pressed(egui::Key::Num8) { jump = Some((Tab::Settings, None)); }
                if i.key_pressed(egui::Key::Num9) { jump = Some((Tab::Feedback, None)); }
            }
            if i.key_pressed(egui::Key::Escape) {
                self.pending_confirm = None;
            }
        });
        if let Some((t, sub)) = jump {
            self.switch_tab(t);
            if let Some(s) = sub {
                self.protection_sub = s;
            }
        }
    }

    fn switch_tab(&mut self, t: Tab) {
        self.tab = t;
        match t {
            Tab::Agents => self.unread_alerts = 0,
            Tab::Apps => self.refresh_ports_async(),
            Tab::Restore => self.refresh_vault_and_persistence(),
            Tab::Storage => self.analyze_cleaner_async(),
            _ => {}
        }
    }

    fn start_scan(&mut self, target: PathBuf) {
        if self.scanning {
            return;
        }
        self.scan_path_input = target.display().to_string();
        self.scanning = true;
        let engine = Arc::clone(&self.engine);
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let report = engine.scan_path(&target, MAX_SCAN_FILE_BYTES);
            let _ = tx.send(BgMessage::ScanDone(report));
        });
    }

    fn refresh_ports_async(&mut self) {
        if self.loading_ports {
            return;
        }
        self.loading_ports = true;
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let entries = list_ports_and_alerts();
            let _ = tx.send(BgMessage::PortsDone(entries));
        });
    }

    fn analyze_cleaner_async(&mut self) {
        if self.analyzing_cleaner {
            return;
        }
        self.analyzing_cleaner = true;
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let cats = default_categories();
            let summary = analyze_categories(&cats);
            let _ = tx.send(BgMessage::CleanerDone(summary));
        });
    }

    fn refresh_vault_and_persistence(&mut self) {
        if self.loading_vault {
            return;
        }
        self.loading_vault = true;
        let q_dir = self.paths.quarantine_dir.clone();
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let quarantine = QuarantineVault::open(q_dir)
                .and_then(|v| v.list())
                .unwrap_or_default();
            let persistence = list_persistence_entries();
            let _ = tx.send(BgMessage::VaultPersistenceDone(quarantine, persistence));
        });
    }

    fn quarantine_finding(&mut self, idx: usize) {
        let Some(f) = self.findings.get(idx).cloned() else {
            return;
        };
        let reason = if f.reasons.is_empty() {
            "Flagged by AegisRust scanner".to_string()
        } else {
            f.reasons.join("; ")
        };
        match QuarantineVault::open(self.paths.quarantine_dir.clone())
            .and_then(|v| v.quarantine_file(&f.path, reason, f.category))
        {
            Ok(_) => {
                self.findings.remove(idx);
                self.refresh_vault_and_persistence();
                self.notify(
                    "Encrypted & moved file to AES-256-GCM Quarantine Vault.",
                    GREEN,
                );
            }
            Err(e) => self.notify(format!("Quarantine failed: {e}"), RED),
        }
    }

    fn answer_assistant(&self, question: &str) -> String {
        let q = question.to_ascii_lowercase();
        let susp_ports: Vec<&PortEntry> = self
            .ports
            .iter()
            .filter(|p| !p.suspicious_reasons.is_empty())
            .collect();
        if q.contains("summary") || q.contains("status") || q.contains("safe") {
            let reclaim: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
            return format!(
                "LIVE SECURITY SUMMARY\n• Memory usage: {}% (App RSS: {:.1} MB)\n• Disk {}: {:.1}/{:.1} GB\n• Active sockets: {} ({} suspicious)\n• Flagged findings: {}\n• Quarantine items: {}\n• Startup entries: {}\n• Reclaimable junk: {}",
                self.telemetry.mem_usage_pct,
                self.telemetry.rss_mb,
                self.telemetry.disk_label,
                self.telemetry.disk_used_gb,
                self.telemetry.disk_total_gb,
                self.ports.len(),
                susp_ports.len(),
                self.findings.len(),
                self.quarantine.len(),
                self.persistence.len(),
                format_bytes(reclaim)
            );
        }
        if q.contains("port") || q.contains("4444") {
            return if susp_ports.is_empty() {
                "No suspicious reverse-shell or C2 ports are active right now.".to_string()
            } else {
                format!(
                    "{} suspicious socket(s) flagged — check Apps / Network Guard (Ctrl+4).",
                    susp_ports.len()
                )
            };
        }
        if q.contains("startup") || q.contains("persist") {
            return format!(
                "{} startup/persistence item(s) detected. Check Restore (Ctrl+6).",
                self.persistence.len()
            );
        }
        if q.contains("clean") || q.contains("junk") || q.contains("temp") {
            let total: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
            return format!(
                "Deep Cleanup found {} reclaimable. Open Storage (Ctrl+3).",
                format_bytes(total)
            );
        }
        "Local telemetry checked! Add a Gemini API key in Settings (Ctrl+8) for full conversational responses.".to_string()
    }

    // ── Header & Left Navigation Rail (Microsoft PC Manager style) ─────────

    fn render_top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("pc_manager_topbar")
            .exact_height(44.0)
            .frame(
                egui::Frame::new()
                    .fill(WINDOW_BG)
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    icons::icon(ui, 24.0, icons::draw_logo_mark);
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("AegisRust PC Manager")
                            .size(15.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let active_threats = self.findings.len()
                            + self
                                .ports
                                .iter()
                                .filter(|p| !p.suspicious_reasons.is_empty())
                                .count();
                        let (dot_col, status_txt) = if active_threats > 0 {
                            (RED, format!("{active_threats} alert(s)"))
                        } else if self.paused_until.is_some() || !self.config.realtime_guard {
                            (AMBER, "Paused".to_string())
                        } else {
                            (GREEN, "Protected".to_string())
                        };
                        egui::Frame::new()
                            .fill(Color32::from_rgb(31, 37, 46))
                            .stroke(Stroke::new(1.0_f32, BORDER_MUTED))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::symmetric(10, 4))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(
                                        Vec2::splat(7.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().circle_filled(r.center(), 3.5, dot_col);
                                    ui.label(
                                        RichText::new(status_txt)
                                            .size(11.0)
                                            .color(TEXT_PRIMARY),
                                    );
                                });
                            });
                    });
                });
            });
    }

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("pc_manager_rail")
            .resizable(false)
            .exact_width(82.0)
            .frame(
                egui::Frame::new()
                    .fill(WINDOW_BG)
                    .inner_margin(Margin::symmetric(4, 6)),
            )
            .show(ctx, |ui| {
                let top_items: [(Tab, &str, usize); 7] = [
                    (Tab::Home, "Home", 0),
                    (Tab::Protection, "Protection", 0),
                    (Tab::Storage, "Storage", 0),
                    (Tab::Apps, "Apps", 0),
                    (Tab::AiTools, "AI Tools", 0),
                    (Tab::Restore, "Restore", 0),
                    (Tab::Agents, "Agents", self.unread_alerts),
                ];

                ui.vertical_centered(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for (tab, label, badge) in top_items {
                        if rail_button(ui, tab, label, self.tab == tab, badge).clicked() {
                            self.switch_tab(tab);
                        }
                    }
                });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    if rail_button(ui, Tab::Feedback, "Feedback", self.tab == Tab::Feedback, 0)
                        .clicked()
                    {
                        self.switch_tab(Tab::Feedback);
                    }
                    if rail_button(ui, Tab::Settings, "Settings", self.tab == Tab::Settings, 0)
                        .clicked()
                    {
                        self.switch_tab(Tab::Settings);
                    }
                });
            });
    }

    // ── HOME TAB (Exact Microsoft PC Manager dashboard layout) ────────────

    fn render_home(&mut self, ui: &mut egui::Ui) {
        let active_threats = self.findings.len()
            + self
                .ports
                .iter()
                .filter(|p| !p.suspicious_reasons.is_empty())
                .count();
        let temp_bytes = self.temp_reclaimable_bytes();
        let temp_label = format_bytes(temp_bytes);
        let paused = self.paused_until.is_some() || !self.config.realtime_guard;

        ScrollArea::vertical().show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 7.0;
            // ── 1. Top Status Hero Banner Card ──────────────────────────
            let (ring_col, headline, link_prefix, link_text, target_tab) = if active_threats > 0 {
                (
                    RED,
                    format!("{active_threats} security issue(s) found"),
                    "Open ",
                    "Protection",
                    Tab::Protection,
                )
            } else if paused {
                (
                    AMBER,
                    "Real-time shield is paused".to_string(),
                    "Resume in ",
                    "Protection",
                    Tab::Protection,
                )
            } else if temp_bytes >= 50 * 1024 * 1024 {
                (
                    ACCENT,
                    "Your PC has a lot of temporary files".to_string(),
                    "Use ",
                    "Deep Cleanup",
                    Tab::Storage,
                )
            } else {
                (
                    GREEN,
                    "Your PC is protected & clean".to_string(),
                    "Run ",
                    "Health check",
                    Tab::Protection,
                )
            };

            let mut hero_clicked = false;
            let hero_resp = compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    // Glowing ring icon
                    let (icon_rect, _) =
                        ui.allocate_exact_size(Vec2::splat(46.0), egui::Sense::hover());
                    ui.painter().circle_stroke(
                        icon_rect.center(),
                        21.0,
                        Stroke::new(3.0_f32, ring_col),
                    );
                    ui.painter().circle_filled(
                        icon_rect.center(),
                        19.5,
                        Color32::from_rgba_unmultiplied(
                            ring_col.r(),
                            ring_col.g(),
                            ring_col.b(),
                            20,
                        ),
                    );
                    let inner = icon_rect.shrink(11.0);
                    if active_threats > 0 {
                        icons::draw_warning_tri(ui.painter(), inner, ring_col);
                    } else if temp_bytes >= 50 * 1024 * 1024 && !paused {
                        icons::draw_broom(ui.painter(), inner, ring_col);
                    } else {
                        icons::draw_shield(ui.painter(), inner, ring_col, false);
                    }

                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(headline)
                                .size(15.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            ui.label(
                                RichText::new(link_prefix)
                                    .size(12.5)
                                    .color(TEXT_MUTED),
                            );
                            if ui
                                .add(
                                    egui::Label::new(
                                        RichText::new(link_text).size(12.5).color(ACCENT),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                hero_clicked = true;
                            }
                            ui.label(
                                RichText::new(if target_tab == Tab::Storage {
                                    " to free up space."
                                } else {
                                    " to review status."
                                })
                                .size(12.5)
                                .color(TEXT_MUTED),
                            );
                        });
                    });

                    // Decorative mini laptop in top-right corner when space permits
                    if ui.available_width() > 68.0 {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                            let (lr, _) =
                                ui.allocate_exact_size(Vec2::new(68.0, 44.0), egui::Sense::hover());
                            icons::draw_mini_laptop(ui.painter(), lr);
                        });
                    }
                });
            });
            let _ = hero_resp;
            if hero_clicked {
                self.switch_tab(target_tab);
                if target_tab == Tab::Protection {
                    self.protection_sub = ProtectionSubTab::Scanner;
                }
            }

            // ── 2. PC Boost Card (with vertical pill bars + full-width Boost button) ──
            compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::icon(ui, 19.0, |p, r| icons::draw_rocket(p, r, TEXT_PRIMARY));
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("PC boost")
                            .size(15.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let smart_resp = ui
                            .add(
                                egui::Label::new(
                                    RichText::new("Set Smart boost").size(12.0).color(ACCENT),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        icons::icon(ui, 17.0, |p, r| icons::draw_gauge(p, r, ACCENT));
                        if smart_resp.clicked() {
                            self.switch_tab(Tab::Settings);
                        }
                    });
                });

                ui.add_space(2.0);
                ui.label(
                    RichText::new("Free up resources to help your PC run faster")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(10.0);

                // Two vertical pill progress indicators side by side (matching screenshot!)
                let mem_frac = (self.telemetry.mem_usage_pct as f32 / 100.0).clamp(0.05, 1.0);
                let temp_mb = temp_bytes as f32 / (1024.0 * 1024.0);
                let temp_frac = (temp_mb / 500.0).clamp(0.06, 1.0);

                ui.columns(2, |cols| {
                    vertical_stat_bar(
                        &mut cols[0],
                        &format!("{}%", self.telemetry.mem_usage_pct),
                        "Memory usage",
                        mem_frac,
                        if self.telemetry.mem_usage_pct >= 88 {
                            RED
                        } else {
                            ACCENT
                        },
                    );
                    vertical_stat_bar(
                        &mut cols[1],
                        &temp_label,
                        "Temporary files",
                        temp_frac,
                        if temp_mb >= 500.0 { AMBER } else { ACCENT },
                    );
                });

                ui.add_space(12.0);
                let boost_lbl = if self.boosting {
                    "Boosting..."
                } else {
                    "Boost"
                };
                if centered_accent_button(ui, boost_lbl, !self.boosting, 38.0) {
                    self.trigger_boost();
                }
            });

            // ── 3. 2×2 Quick Action Tiles (Health check, Process, Deep cleanup, Startup) ──
            let last_check_str = match self.last_health_check {
                Some(dt) => dt.format("%H:%M").to_string(),
                None => "--".to_string(),
            };
            let apps_count = self.unique_app_count();
            let disk_sub = format!(
                "{:.1}GB/{:.1}GB",
                self.telemetry.disk_used_gb, self.telemetry.disk_total_gb
            );

            ui.columns(2, |cols| {
                if pc_tile(
                    &mut cols[0],
                    "Health check",
                    "Last check",
                    &last_check_str,
                    |p, r| icons::draw_health(p, r, TEXT_PRIMARY),
                ) {
                    self.switch_tab(Tab::Protection);
                    self.protection_sub = ProtectionSubTab::Scanner;
                    if let Some(dl) = self.paths.downloads_dir.clone() {
                        self.start_scan(dl);
                    }
                }
                if pc_tile(
                    &mut cols[1],
                    "Process",
                    "In progress",
                    &format!("{apps_count} Apps"),
                    |p, r| icons::draw_apps(p, r, TEXT_PRIMARY, false),
                ) {
                    self.switch_tab(Tab::Apps);
                }
            });

            ui.add_space(6.0);

            ui.columns(2, |cols| {
                if pc_tile(
                    &mut cols[0],
                    "Deep cleanup",
                    &self.telemetry.disk_label,
                    &disk_sub,
                    |p, r| icons::draw_broom(p, r, TEXT_PRIMARY),
                ) {
                    self.switch_tab(Tab::Storage);
                }
                if pc_tile(
                    &mut cols[1],
                    "Startup",
                    "Manage startup items",
                    &format!("{} items", self.persistence.len()),
                    |p, r| icons::draw_power(p, r, TEXT_PRIMARY),
                ) {
                    self.switch_tab(Tab::Restore);
                }
            });

            // ── 4. Bottom Featured AI Banner Card (like "Circle to Act") ──
            compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::icon(ui, 28.0, icons::draw_sparkle_ai);
                    ui.add_space(4.0);
                    let txt_w = (ui.available_width() - 82.0).max(120.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(txt_w, 0.0),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(
                                RichText::new("Gemini AI Assistant")
                                    .size(14.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new("Explain alerts, ports & startups")
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                )
                                .wrap(),
                            );
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(subtle_button("Ask AI")).clicked() {
                            self.switch_tab(Tab::AiTools);
                        }
                    });
                });
            });
        });
    }

    // ── PROTECTION TAB (Segmented: Real-Time Shields | Antivirus Scanner) ──

    fn render_protection(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            icons::icon(ui, 22.0, |p, r| icons::draw_shield(p, r, ACCENT, true));
            ui.label(
                RichText::new("Protection")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let paused = self.paused_until.is_some();
                if ui
                    .add(subtle_button(if paused { "Resume" } else { "Pause 15m" }))
                    .clicked()
                {
                    if paused {
                        self.paused_until = None;
                    } else {
                        self.paused_until = Some(Instant::now() + Duration::from_secs(15 * 60));
                    }
                    self.persist_config();
                }
            });
        });
        ui.add_space(8.0);

        // Clean segmented pill switcher
        egui::Frame::new()
            .fill(INPUT_BG)
            .stroke(Stroke::new(1.0_f32, BORDER_MUTED))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(4))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let s_sel = self.protection_sub == ProtectionSubTab::Shields;
                    let c_sel = self.protection_sub == ProtectionSubTab::Scanner;
                    let w = ((ui.available_width() - 10.0) * 0.5).max(90.0);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Real-Time Shields")
                                    .color(if s_sel { BLACK } else { TEXT_PRIMARY })
                                    .strong()
                                    .size(12.5),
                            )
                            .fill(if s_sel { ACCENT } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(w, 30.0)),
                        )
                        .clicked()
                    {
                        self.protection_sub = ProtectionSubTab::Shields;
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Health Scan")
                                    .color(if c_sel { BLACK } else { TEXT_PRIMARY })
                                    .strong()
                                    .size(12.5),
                            )
                            .fill(if c_sel { ACCENT } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(w, 30.0)),
                        )
                        .clicked()
                    {
                        self.protection_sub = ProtectionSubTab::Scanner;
                    }
                });
            });

        ui.add_space(10.0);
        match self.protection_sub {
            ProtectionSubTab::Shields => self.render_shields_inner(ui),
            ProtectionSubTab::Scanner => self.render_scanner_inner(ui),
        }
    }

    fn render_shields_inner(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical().show(ui, |ui| {
            let mut toggled = false;
            toggled |= shield_toggle_card(
                ui,
                "Downloads & Hot-Folder Guard",
                "Watches Downloads, Desktop & Startup with Mark-of-the-Web checks",
                &mut self.config.realtime_guard,
                |p, r| icons::draw_scan(p, r, ACCENT),
            );
            toggled |= shield_toggle_card(
                ui,
                "Persistence & Hosts Guard",
                "Diff-watches hosts file, Startup folders, XDG autostart & Run keys",
                &mut self.config.persistence_guard,
                |p, r| icons::draw_wrench(p, r, ACCENT),
            );
            toggled |= shield_toggle_card(
                ui,
                "Process & Behavior EDR",
                "Flags suspicious parent->child chains (e.g. Office spawning PowerShell)",
                &mut self.config.edr_guard,
                |p, r| icons::draw_robot(p, r, ACCENT),
            );
            toggled |= shield_toggle_card(
                ui,
                "Ransomware Canary Shield",
                "Decoy canary files in Documents/Desktop + high-entropy write detection",
                &mut self.config.ransomware_shield,
                |p, r| icons::draw_lock(p, r, ACCENT),
            );
            toggled |= shield_toggle_card(
                ui,
                "Network & Sniffer IDS",
                "Live TCP/UDP sockets, C2 ports, LOLBins & packet capture detectors",
                &mut self.config.netguard_active,
                |p, r| icons::draw_apps(p, r, ACCENT, false),
            );
            toggled |= shield_toggle_card(
                ui,
                "Webcam / Mic Privacy Alert",
                "Saved preference — live OS handle hook tracked in gap roadmap",
                &mut self.config.webcam_alert,
                |p, r| icons::draw_warning_tri(p, r, AMBER),
            );

            if toggled {
                self.persist_config();
                self.notify("Shield settings saved to config.json.", GREEN);
            }
        });
    }

    fn render_scanner_inner(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical().show(ui, |ui| {
            compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Scan Path")
                        .size(12.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.scan_path_input)
                        .desired_width(ui.available_width())
                        .hint_text("Select folder or file path...")
                        .font(egui::FontId::monospace(11.5)),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !self.scanning && !self.scan_path_input.trim().is_empty(),
                            primary_button(if self.scanning {
                                "Scanning..."
                            } else {
                                "Scan Now"
                            }),
                        )
                        .clicked()
                    {
                        self.start_scan(PathBuf::from(self.scan_path_input.trim()));
                    }
                    if ui.add(subtle_button("Browse...")).clicked() {
                        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                            self.scan_path_input = folder.display().to_string();
                        }
                    }
                    if let Some(dl) = self.paths.downloads_dir.clone() {
                        if ui
                            .add_enabled(!self.scanning, subtle_button("Downloads"))
                            .clicked()
                        {
                            self.start_scan(dl);
                        }
                    }
                    if let Some(desk) = dirs::desktop_dir() {
                        if ui
                            .add_enabled(!self.scanning, subtle_button("Desktop"))
                            .clicked()
                        {
                            self.start_scan(desk);
                        }
                    }
                    if ui
                        .add_enabled(!self.scanning, subtle_button("Temp"))
                        .clicked()
                    {
                        self.start_scan(std::env::temp_dir());
                    }
                });
                if self.scanning {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("Scanning with bounded streaming RAM...")
                                .size(12.0)
                                .color(ACCENT),
                        );
                    });
                }
            });

            if let Some(report) = &self.last_report {
                ui.add_space(8.0);
                accent_card_frame(if self.findings.is_empty() {
                    GREEN
                } else {
                    RED
                })
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "Last scan: {} files • {} • {} threat(s) • {} skipped",
                            report.scanned_files,
                            format_bytes(report.total_bytes),
                            self.findings.len(),
                            report.skipped_files
                        ))
                        .monospace()
                        .size(11.5)
                        .color(if self.findings.is_empty() {
                            GREEN
                        } else {
                            RED
                        }),
                    );
                });
            }

            ui.add_space(10.0);
            ui.label(
                RichText::new(format!("Flagged Findings ({})", self.findings.len()))
                    .size(14.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);

            let mut to_quarantine: Option<usize> = None;
            if self.findings.is_empty() {
                compact_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        icons::icon(ui, 20.0, |p, r| icons::draw_check_circle(p, r, GREEN));
                        ui.label(
                            RichText::new("No threats detected. Run a scan above anytime.")
                                .size(12.5)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            }
            for (idx, f) in self.findings.iter().enumerate() {
                threat_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("[{:?}] {}", f.severity, f.path.display()))
                            .monospace()
                            .strong()
                            .color(RED),
                    );
                    ui.label(
                        RichText::new(format!(
                            "sha256={} | {} | entropy {:.2}/8.00",
                            f.short_hash(),
                            f.binary_format,
                            f.entropy
                        ))
                        .monospace()
                        .size(11.0)
                        .color(TEXT_MUTED),
                    );
                    for r in &f.reasons {
                        ui.label(RichText::new(format!("• {r}")).size(11.5).color(TEXT_PRIMARY));
                    }
                    ui.add_space(6.0);
                    if ui.add(danger_button("Quarantine")).clicked() {
                        to_quarantine = Some(idx);
                    }
                });
                ui.add_space(6.0);
            }
            if let Some(idx) = to_quarantine {
                self.quarantine_finding(idx);
            }
        });
    }

    // ── STORAGE TAB (Deep Cleanup / System Cleaner) ────────────────────────

    fn render_storage(&mut self, ui: &mut egui::Ui) {
        let selected_total: u64 = self
            .cleaner_cats
            .iter()
            .filter(|c| self.selected_cats.contains(&c.id))
            .map(|c| c.reclaimable_bytes)
            .sum();

        ui.horizontal(|ui| {
            icons::icon(ui, 22.0, |p, r| icons::draw_storage(p, r, ACCENT, true));
            ui.label(
                RichText::new("Deep Cleanup")
                    .size(18.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!self.analyzing_cleaner, subtle_button("Analyze"))
                    .clicked()
                {
                    self.analyze_cleaner_async();
                }
            });
        });

        ui.add_space(8.0);

        // Disk usage bar summary card
        compact_card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let frac = if self.telemetry.disk_total_gb > 0.0 {
                (self.telemetry.disk_used_gb / self.telemetry.disk_total_gb) as f32
            } else {
                0.0
            };
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(&self.telemetry.disk_label)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{:.1}GB / {:.1}GB",
                            self.telemetry.disk_used_gb, self.telemetry.disk_total_gb
                        ))
                        .monospace()
                        .size(12.0)
                        .color(ACCENT),
                    );
                });
            });
            ui.add_space(6.0);
            horizontal_bar(ui, frac, if frac > 0.9 { RED } else { ACCENT });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !self.selected_cats.is_empty(),
                        primary_button(&format!("Clean ({})", format_bytes(selected_total))),
                    )
                    .clicked()
                {
                    let ids: Vec<String> = self.selected_cats.iter().cloned().collect();
                    self.pending_confirm = Some(PendingConfirm::CleanCategories {
                        ids,
                        bytes: selected_total,
                    });
                }
                if ui
                    .add_enabled(!self.selected_cats.is_empty(), subtle_button("Dry Run"))
                    .clicked()
                {
                    let ids: Vec<String> = self.selected_cats.iter().cloned().collect();
                    let res = clean_selected_categories(&ids, true);
                    self.notify(
                        format!(
                            "Dry-run: {} files ({}) reclaimable.",
                            res.removed_files,
                            format_bytes(res.reclaimed_bytes)
                        ),
                        ACCENT,
                    );
                    self.last_clean_result = Some(res);
                }
            });
        });

        ui.add_space(8.0);
        if self.analyzing_cleaner {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("Measuring reclaimable space...")
                        .size(12.0)
                        .color(ACCENT),
                );
            });
        }

        ScrollArea::vertical().show(ui, |ui| {
            for c in &self.cleaner_cats {
                compact_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let mut checked = self.selected_cats.contains(&c.id);
                        if ui.checkbox(&mut checked, "").changed() {
                            if checked {
                                self.selected_cats.insert(c.id.clone());
                            } else {
                                self.selected_cats.remove(&c.id);
                            }
                        }
                        let text_w = (ui.available_width() - 78.0).max(110.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(text_w, 0.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&c.label).strong().color(TEXT_PRIMARY),
                                    )
                                    .wrap(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&c.description)
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    )
                                    .wrap(),
                                );
                                ui.label(
                                    RichText::new(format!("{} files", c.file_count))
                                        .monospace()
                                        .size(10.5)
                                        .color(TEXT_MUTED),
                                );
                            },
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format_bytes(c.reclaimable_bytes))
                                    .monospace()
                                    .strong()
                                    .size(13.0)
                                    .color(ACCENT),
                            );
                        });
                    });
                });
                ui.add_space(6.0);
            }
            if let Some(res) = &self.last_clean_result {
                accent_card_frame(GREEN).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "{}: {} files • {} • skipped in-use: {}",
                            if res.dry_run { "DRY RUN" } else { "CLEANED" },
                            res.removed_files,
                            format_bytes(res.reclaimed_bytes),
                            res.skipped_in_use
                        ))
                        .monospace()
                        .strong()
                        .color(GREEN),
                    );
                });
            }
        });
    }

    // ── APPS TAB (Processes, Network Guard & Firewall Blocking) ───────────

    fn render_apps(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            icons::icon(ui, 22.0, |p, r| icons::draw_apps(p, r, ACCENT, true));
            ui.label(
                RichText::new("Apps & Network Guard")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !self.loading_ports,
                        primary_button(if self.loading_ports {
                            "Refreshing..."
                        } else {
                            "Refresh"
                        }),
                    )
                    .clicked()
                {
                    self.refresh_ports_async();
                }
            });
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.port_filter)
                    .hint_text("Filter process, port, IP or PID...")
                    .desired_width((ui.available_width() - 135.0).max(160.0))
                    .font(egui::FontId::monospace(11.5)),
            );
            ui.checkbox(&mut self.suspicious_only, "Suspicious");
        });
        ui.add_space(8.0);

        let filter = self.port_filter.to_ascii_lowercase();
        let mut kill_target: Option<(u32, String)> = None;
        let mut block_target: Option<String> = None;
        let wide = ui.available_width() > 640.0;

        ScrollArea::vertical().show(ui, |ui| {
            if wide {
                compact_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::Grid::new("ports_grid")
                        .striped(true)
                        .spacing(Vec2::new(12.0, 6.0))
                        .show(ui, |ui| {
                            for hdr in [
                                "PROTO", "LOCAL", "REMOTE", "PID", "PROCESS", "STATE", "ACTIONS",
                            ] {
                                ui.label(
                                    RichText::new(hdr)
                                        .monospace()
                                        .strong()
                                        .size(11.0)
                                        .color(ACCENT),
                                );
                            }
                            ui.end_row();
                            for p in &self.ports {
                                if self.suspicious_only && p.suspicious_reasons.is_empty() {
                                    continue;
                                }
                                let proc_name = p.process_name.as_deref().unwrap_or("-");
                                let local = format!("{}:{}", p.local_addr, p.local_port);
                                let remote = p
                                    .remote_addr
                                    .as_ref()
                                    .map(|a| format!("{a}:{}", p.remote_port.unwrap_or(0)))
                                    .unwrap_or_else(|| "-".to_string());
                                let pid_str = p
                                    .pid
                                    .map(|x| x.to_string())
                                    .unwrap_or_else(|| "-".to_string());
                                if !filter.is_empty()
                                    && !format!(
                                        "{local} {remote} {proc_name} {pid_str} {}",
                                        p.protocol
                                    )
                                    .to_ascii_lowercase()
                                    .contains(&filter)
                                {
                                    continue;
                                }
                                let col = if p.suspicious_reasons.is_empty() {
                                    TEXT_PRIMARY
                                } else {
                                    RED
                                };
                                ui.label(
                                    RichText::new(&p.protocol).monospace().size(11.0).color(col),
                                );
                                ui.label(
                                    RichText::new(local).monospace().size(11.0).color(col),
                                );
                                ui.label(
                                    RichText::new(remote)
                                        .monospace()
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                );
                                ui.label(
                                    RichText::new(pid_str).monospace().size(11.0).color(col),
                                );
                                ui.label(
                                    RichText::new(proc_name).monospace().size(11.0).color(col),
                                );
                                ui.label(
                                    RichText::new(&p.state)
                                        .monospace()
                                        .size(10.5)
                                        .color(TEXT_MUTED),
                                );
                                ui.horizontal(|ui| {
                                    if let Some(pid) = p.pid {
                                        if pid > 4 {
                                            if ui.add(danger_button("Kill")).clicked() {
                                                kill_target = Some((pid, proc_name.to_string()));
                                            }
                                            if let Some(exe) = &p.exe_path {
                                                if ui.add(subtle_button("Block")).clicked() {
                                                    block_target = Some(exe.clone());
                                                }
                                            }
                                        } else {
                                            ui.label(
                                                RichText::new("SYSTEM")
                                                    .monospace()
                                                    .size(10.0)
                                                    .color(TEXT_MUTED),
                                            );
                                        }
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });
            } else {
                // Sleek PC Manager card-per-process layout for compact window width
                for p in &self.ports {
                    if self.suspicious_only && p.suspicious_reasons.is_empty() {
                        continue;
                    }
                    let proc_name = p.process_name.as_deref().unwrap_or("unknown");
                    let local = format!("{}:{}", p.local_addr, p.local_port);
                    let remote = p
                        .remote_addr
                        .as_ref()
                        .map(|a| format!("{a}:{}", p.remote_port.unwrap_or(0)))
                        .unwrap_or_else(|| "-".to_string());
                    let pid_str = p
                        .pid
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    if !filter.is_empty()
                        && !format!("{local} {remote} {proc_name} {pid_str} {}", p.protocol)
                            .to_ascii_lowercase()
                            .contains(&filter)
                    {
                        continue;
                    }
                    let susp = !p.suspicious_reasons.is_empty();
                    let frame = if susp {
                        threat_card_frame()
                    } else {
                        compact_card_frame()
                    };
                    frame.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            icons::icon(ui, 20.0, |pt, r| {
                                icons::draw_apps(pt, r, if susp { RED } else { ACCENT }, false)
                            });
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(format!("{proc_name}  (PID {pid_str})"))
                                        .strong()
                                        .size(12.5)
                                        .color(if susp { RED } else { TEXT_PRIMARY }),
                                );
                                ui.label(
                                    RichText::new(format!("{}  {} -> {}", p.protocol, local, remote))
                                        .monospace()
                                        .size(10.5)
                                        .color(TEXT_MUTED),
                                );
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if let Some(pid) = p.pid {
                                    if pid > 4 {
                                        if ui.add(danger_button("Kill")).clicked() {
                                            kill_target = Some((pid, proc_name.to_string()));
                                        }
                                        if let Some(exe) = &p.exe_path {
                                            if ui.add(subtle_button("Block")).clicked() {
                                                block_target = Some(exe.clone());
                                            }
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new("SYS")
                                                .monospace()
                                                .size(10.0)
                                                .color(TEXT_MUTED),
                                        );
                                    }
                                }
                            });
                        });
                    });
                    ui.add_space(5.0);
                }
            }
        });

        if let Some((pid, process)) = kill_target {
            self.pending_confirm = Some(PendingConfirm::KillPid { pid, process });
        }
        if let Some(exe) = block_target {
            match block_app_outbound(&exe) {
                Ok(msg) => {
                    if !self.config.blocked_apps.contains(&exe) {
                        self.config.blocked_apps.push(exe);
                        self.persist_config();
                    }
                    self.notify(msg, GREEN);
                }
                Err(e) => self.notify(e, RED),
            }
        }
    }

    // ── AI TOOLS TAB (Gemini AI Security Assistant) ───────────────────────

    fn render_ai_tools(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            icons::icon(ui, 26.0, icons::draw_sparkle_ai);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Gemini AI Assistant")
                        .size(17.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(format!("Model: {}", self.config.gemini_model))
                        .monospace()
                        .size(10.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(subtle_button("API Key")).clicked() {
                    self.switch_tab(Tab::Settings);
                }
            });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            for prompt in [
                "Live security summary",
                "Check suspicious ports",
                "Explain startup items",
                "How much junk can I clean?",
            ] {
                if ui
                    .add_enabled(!self.gemini_busy, subtle_button(prompt))
                    .clicked()
                {
                    self.send_to_gemini(prompt.to_string());
                }
            }
        });

        if let Some(notice) = &self.offline_notice {
            ui.add_space(6.0);
            threat_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::icon(ui, 18.0, |p, r| icons::draw_warning_tri(p, r, RED));
                    ui.label(
                        RichText::new(format!("OFFLINE: {notice}"))
                            .strong()
                            .size(12.0)
                            .color(RED),
                    );
                });
            });
        }

        ui.add_space(8.0);
        let input_reserve = 56.0;
        let chat_h = (ui.available_height() - input_reserve).max(160.0);
        ScrollArea::vertical()
            .max_height(chat_h)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for m in &self.chat {
                    let frame = if m.is_user {
                        accent_card_frame(ACCENT)
                    } else {
                        compact_card_frame()
                    };
                    frame.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(if m.is_user {
                                "YOU"
                            } else {
                                "AEGIS GEMINI"
                            })
                            .monospace()
                            .strong()
                            .size(10.0)
                            .color(if m.is_user { ACCENT } else { GREEN }),
                        );
                        ui.add_space(3.0);
                        ui.label(RichText::new(&m.text).size(12.5).color(TEXT_PRIMARY));
                    });
                    ui.add_space(6.0);
                }
                if self.gemini_busy {
                    compact_card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(RichText::new("Asking Gemini...").color(ACCENT));
                        });
                    });
                }
            });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.chat_input)
                    .desired_width((ui.available_width() - 84.0).max(140.0))
                    .hint_text("Ask about port 4444, LOLBins, startup...")
                    .font(egui::FontId::monospace(12.0)),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui
                .add_enabled(
                    !self.gemini_busy,
                    primary_button(if self.gemini_busy { "..." } else { "Send" }),
                )
                .clicked()
                || enter)
                && !self.chat_input.trim().is_empty()
            {
                let q = self.chat_input.trim().to_string();
                self.chat_input.clear();
                self.send_to_gemini(q);
            }
        });
    }

    // ── RESTORE TAB (AES-256-GCM Quarantine Vault & Startup Monitor) ──────

    fn render_restore(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            icons::icon(ui, 22.0, |p, r| icons::draw_wrench(p, r, ACCENT));
            ui.label(
                RichText::new("Restore & Startup")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !self.loading_vault,
                        primary_button(if self.loading_vault {
                            "Loading..."
                        } else {
                            "Refresh"
                        }),
                    )
                    .clicked()
                {
                    self.refresh_vault_and_persistence();
                }
                if self.loading_vault {
                    ui.spinner();
                }
            });
        });

        ui.add_space(8.0);
        ScrollArea::vertical().show(ui, |ui| {
            ui.horizontal(|ui| {
                icons::icon(ui, 16.0, |p, r| icons::draw_lock(p, r, ACCENT));
                ui.label(
                    RichText::new(format!("Quarantine Vault ({})", self.quarantine.len()))
                        .size(14.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });
            ui.add_space(4.0);

            let mut restore_id: Option<String> = None;
            let mut shred_target: Option<(String, String)> = None;
            compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                if self.quarantine.is_empty() {
                    ui.label(
                        RichText::new("Quarantine vault is empty — no isolated threats.")
                            .color(TEXT_MUTED),
                    );
                } else {
                    for r in &self.quarantine {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(r.original_path.display().to_string())
                                    .monospace()
                                    .strong()
                                    .color(AMBER),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} • {}",
                                    r.reason,
                                    format_bytes(r.size_bytes)
                                ))
                                .monospace()
                                .size(11.0)
                                .color(TEXT_MUTED),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui.add(success_button("Restore")).clicked() {
                                    restore_id = Some(r.id.clone());
                                }
                                if ui.add(danger_button("Shred")).clicked() {
                                    shred_target = Some((
                                        r.id.clone(),
                                        r.original_path
                                            .file_name()
                                            .and_then(|n| n.to_str())
                                            .unwrap_or("file")
                                            .to_string(),
                                    ));
                                }
                            });
                        });
                        ui.separator();
                    }
                }
            });
            if let Some(id) = restore_id {
                match QuarantineVault::open(self.paths.quarantine_dir.clone())
                    .and_then(|v| v.restore(&id, None))
                {
                    Ok(dest) => {
                        self.notify(format!("Restored to {}", dest.display()), GREEN);
                        self.refresh_vault_and_persistence();
                    }
                    Err(e) => self.notify(format!("Restore failed: {e}"), RED),
                }
            }
            if let Some((id, original_name)) = shred_target {
                self.pending_confirm = Some(PendingConfirm::ShredQuarantine { id, original_name });
            }

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                icons::icon(ui, 16.0, |p, r| icons::draw_power(p, r, ACCENT));
                ui.label(
                    RichText::new(format!("Startup & Persistence ({})", self.persistence.len()))
                        .size(14.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });
            ui.add_space(4.0);

            if self.persistence.is_empty() {
                compact_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("No persistence items found.").color(TEXT_MUTED));
                });
            } else {
                for item in &self.persistence {
                    compact_card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&item.name)
                                        .strong()
                                        .size(12.5)
                                        .color(if item.suspicious { AMBER } else { TEXT_PRIMARY }),
                                );
                                ui.label(
                                    RichText::new(&item.source)
                                        .monospace()
                                        .size(10.5)
                                        .color(TEXT_MUTED),
                                );
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{:?}", item.severity))
                                        .monospace()
                                        .size(10.5)
                                        .color(if item.suspicious { AMBER } else { GREEN }),
                                );
                            });
                        });
                    });
                    ui.add_space(5.0);
                }
            }
        });
    }

    // ── AGENTS TAB (EDR Activity Timeline & Real-Time Agents) ─────────────

    fn render_agents(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            icons::icon(ui, 22.0, |p, r| icons::draw_robot(p, r, ACCENT));
            ui.label(
                RichText::new("Agents & Live Activity")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(subtle_button("Clear")).clicked() {
                    if let Ok(mut list) = self.ids_events.lock() {
                        list.clear();
                    }
                }
            });
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (lbl, sev) in [
                ("All", None),
                ("Critical", Some(AlertSeverity::Critical)),
                ("High", Some(AlertSeverity::High)),
                ("Medium", Some(AlertSeverity::Medium)),
                ("Info", Some(AlertSeverity::Info)),
            ] {
                let selected = self.activity_filter == sev;
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(lbl)
                                .color(if selected { BLACK } else { TEXT_PRIMARY })
                                .strong()
                                .size(11.5),
                        )
                        .fill(if selected { ACCENT } else { PANEL_BG })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(12)),
                    )
                    .clicked()
                {
                    self.activity_filter = sev;
                }
            }
        });

        ui.add_space(8.0);
        ScrollArea::vertical().show(ui, |ui| {
            let snapshot = self.ids_events.lock().map(|l| l.clone()).unwrap_or_default();
            let mut shown = 0usize;
            for ev in snapshot {
                if let Some(f) = self.activity_filter {
                    if ev.severity != f {
                        continue;
                    }
                }
                shown += 1;
                let col = match ev.severity {
                    AlertSeverity::Critical | AlertSeverity::High => RED,
                    AlertSeverity::Medium => AMBER,
                    _ => GREEN,
                };
                compact_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(ev.at.format("%H:%M:%S").to_string())
                                .monospace()
                                .size(10.5)
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            RichText::new(format!("[{}]", ev.source))
                                .monospace()
                                .strong()
                                .size(11.0)
                                .color(col),
                        );
                    });
                    ui.add_space(2.0);
                    ui.label(RichText::new(&ev.message).size(12.0).color(TEXT_PRIMARY));
                });
                ui.add_space(5.0);
            }
            if shown == 0 {
                compact_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("No matching agent events recorded.").color(TEXT_MUTED));
                });
            }
        });
    }

    // ── SETTINGS TAB ───────────────────────────────────────────────────────

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            icons::icon(ui, 22.0, |p, r| icons::draw_settings(p, r, ACCENT));
            ui.label(
                RichText::new("Settings")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.add_space(8.0);

        ScrollArea::vertical().show(ui, |ui| {
            compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Startup & Behavior")
                        .strong()
                        .color(ACCENT),
                );
                ui.add_space(6.0);
                let mut auto = self.autostart_active;
                if ui
                    .checkbox(
                        &mut auto,
                        "Start automatically when PC turns on (minimized to tray)",
                    )
                    .changed()
                {
                    if auto {
                        if let Ok(exe) = std::env::current_exe() {
                            match enable_autostart(&exe) {
                                Ok(()) => {
                                    self.autostart_active = true;
                                    self.config.start_on_boot = true;
                                    self.persist_config();
                                    self.notify("Autostart enabled.", GREEN);
                                }
                                Err(e) => self.notify(format!("Autostart failed: {e}"), RED),
                            }
                        }
                    } else {
                        let _ = disable_autostart();
                        self.autostart_active = false;
                        self.config.start_on_boot = false;
                        self.persist_config();
                        self.notify("Autostart disabled.", AMBER);
                    }
                }
                if ui
                    .checkbox(
                        &mut self.config.gaming_silent_mode,
                        "Gaming / Silent Mode (suppress non-critical toasts)",
                    )
                    .changed()
                {
                    self.persist_config();
                }
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Pop-up Alert Sensitivity:")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.horizontal(|ui| {
                    for mode in ["paranoid", "balanced", "silent"] {
                        let sel = self.config.alert_sensitivity == mode;
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(mode.to_uppercase())
                                        .color(if sel { BLACK } else { TEXT_PRIMARY })
                                        .strong()
                                        .size(11.0),
                                )
                                .fill(if sel { ACCENT } else { PANEL_BG })
                                .stroke(Stroke::NONE)
                                .corner_radius(CornerRadius::same(6)),
                            )
                            .clicked()
                        {
                            self.config.alert_sensitivity = mode.to_string();
                            self.persist_config();
                        }
                    }
                });
            });

            ui.add_space(8.0);
            compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Trusted & Blocked Apps")
                        .strong()
                        .color(ACCENT),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.trusted_input)
                            .hint_text("e.g. code.exe")
                            .desired_width((ui.available_width() - 95.0).max(120.0)),
                    );
                    if ui.add(primary_button("Trust")).clicked()
                        && !self.trusted_input.trim().is_empty()
                    {
                        let v = self.trusted_input.trim().to_string();
                        self.trusted_input.clear();
                        if !self.config.trusted_apps.contains(&v) {
                            self.config.trusted_apps.push(v);
                            self.persist_config();
                        }
                    }
                });
                if !self.config.trusted_apps.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Trusted: {}", self.config.trusted_apps.join(", ")))
                            .monospace()
                            .size(11.0)
                            .color(GREEN),
                    );
                }
                if !self.config.blocked_apps.is_empty() {
                    let mut unblock: Option<String> = None;
                    for b in &self.config.blocked_apps {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("Blocked: {b}"))
                                    .monospace()
                                    .size(11.0)
                                    .color(RED),
                            );
                            if ui.add(subtle_button("Unblock")).clicked() {
                                unblock = Some(b.clone());
                            }
                        });
                    }
                    if let Some(exe) = unblock {
                        let _ = unblock_app_outbound(&exe);
                        self.config.blocked_apps.retain(|x| x != &exe);
                        self.persist_config();
                    }
                }
            });

            ui.add_space(8.0);
            compact_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Gemini AI Configuration")
                        .strong()
                        .color(ACCENT),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("API Key (or set GEMINI_API_KEY env var):")
                        .size(11.5)
                        .color(TEXT_MUTED),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.gemini_api_key)
                        .password(true)
                        .desired_width(ui.available_width())
                        .hint_text("Paste Gemini API key..."),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Model:").size(11.5).color(TEXT_MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.gemini_model)
                        .desired_width(ui.available_width()),
                );
                ui.add_space(8.0);
                if ui.add(primary_button("Save Gemini Settings")).clicked() {
                    self.persist_config();
                    self.notify("Gemini settings saved to config.json.", GREEN);
                }
            });
        });
    }

    // ── FEEDBACK & ABOUT TAB ───────────────────────────────────────────────

    fn render_feedback(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            icons::icon(ui, 22.0, |p, r| icons::draw_feedback(p, r, ACCENT));
            ui.label(
                RichText::new("Feedback & Diagnostics")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.add_space(10.0);

        compact_card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                icons::icon(ui, 36.0, icons::draw_logo_mark);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("AegisRust PC Manager")
                            .size(16.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!(
                            "v{} • {} ({})",
                            env!("CARGO_PKG_VERSION"),
                            std::env::consts::OS,
                            std::env::consts::ARCH
                        ))
                        .monospace()
                        .size(11.5)
                        .color(ACCENT),
                    );
                });
            });
            ui.add_space(10.0);
            ui.label(
                RichText::new("Pure-Rust desktop antivirus, PC boost, behavioral EDR, outbound firewall & Gemini AI assistant. Zero Electron. Zero WebView.")
                    .size(12.5)
                    .color(TEXT_MUTED),
            );
        });

        ui.add_space(10.0);
        ui.columns(2, |cols| {
            metric_card(
                &mut cols[0],
                "APP RAM RSS",
                &format!("{:.1} MB", self.telemetry.rss_mb),
                GREEN,
            );
            metric_card(
                &mut cols[1],
                "SIGNATURES",
                &self.engine.signature_count().to_string(),
                ACCENT,
            );
        });
        ui.add_space(8.0);
        ui.columns(2, |cols| {
            metric_card(
                &mut cols[0],
                "SOCKETS",
                &self.ports.len().to_string(),
                TEXT_PRIMARY,
            );
            metric_card(
                &mut cols[1],
                "SYSTEM RAM",
                &format!("{}%", self.telemetry.mem_usage_pct),
                if self.telemetry.mem_usage_pct > 85 {
                    AMBER
                } else {
                    ACCENT
                },
            );
        });

        ui.add_space(12.0);
        compact_card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Open Source & Bug Reports")
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("github.com/parthasdey2304/sentry-vision")
                    .monospace()
                    .size(12.0)
                    .color(ACCENT),
            );
            ui.add_space(8.0);
            if ui.add(subtle_button("Copy Diagnostics Snapshot")).clicked() {
                ui.ctx().copy_text(self.build_system_context());
                self.notify("Copied live diagnostics snapshot to clipboard.", GREEN);
            }
        });
    }

    // ── Modals ─────────────────────────────────────────────────────────────

    fn render_popup_modal(&mut self, ctx: &egui::Context) {
        let Some(popup) = self.active_popup.as_ref() else {
            return;
        };
        let ev = popup.event.clone();
        let spid = popup.suspended_pid;
        let remaining = popup
            .countdown_secs
            .saturating_sub(popup.opened_at.elapsed().as_secs());

        let mut decision: Option<AlertAction> = None;
        egui::Window::new(
            RichText::new(format!("Security Alert ({:?})", ev.severity))
                .strong()
                .color(RED),
        )
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .frame(threat_card_frame())
        .show(ctx, |ui| {
            ui.set_max_width(420.0);
            ui.label(
                RichText::new(&ev.action_attempted)
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(RichText::new(&ev.summary).size(12.0).color(TEXT_MUTED));
            ui.add_space(6.0);
            if let Some(app) = &ev.app_name {
                ui.label(RichText::new(format!("App: {app}")).monospace().color(AMBER));
            }
            if let Some(pid) = ev.pid {
                ui.label(RichText::new(format!("PID: {pid}")).monospace().color(AMBER));
            }
            if let Some(path) = &ev.file_path {
                ui.label(
                    RichText::new(format!("Path: {}", path.display()))
                        .monospace()
                        .size(11.0)
                        .color(TEXT_PRIMARY),
                );
            }
            if let Some(pid) = spid {
                ui.label(
                    RichText::new(format!("STOPPED: PID {pid} is frozen until you decide."))
                        .monospace()
                        .strong()
                        .size(11.5)
                        .color(RED),
                );
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("Auto-blocking in {remaining}s..."))
                    .monospace()
                    .size(11.5)
                    .color(AMBER),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add(danger_button("Block & Kill")).clicked() {
                    decision = Some(AlertAction::BlockAndKill);
                }
                if ev.file_path.is_some() && ui.add(primary_button("Quarantine")).clicked() {
                    decision = Some(AlertAction::QuarantineFile);
                }
                if ui.add(subtle_button("Allow Once")).clicked() {
                    decision = Some(AlertAction::AllowOnce);
                }
                if ev.app_name.is_some() && ui.add(success_button("Trust App")).clicked() {
                    decision = Some(AlertAction::TrustApp);
                }
            });
        });

        if let Some(action) = decision {
            self.handle_popup_decision(ctx, ev, action, spid);
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_confirm.clone() else {
            return;
        };
        let (title, detail, confirm_label) = match &action {
            PendingConfirm::KillPid { pid, process } => (
                "Terminate Process",
                format!("Force-terminate PID {pid} ({process})? Unsaved work will be lost."),
                "Kill PID",
            ),
            PendingConfirm::ShredQuarantine { original_name, .. } => (
                "Permanent Shred",
                format!(
                    "Permanently overwrite and delete '{original_name}'? This cannot be undone."
                ),
                "Shred Now",
            ),
            PendingConfirm::CleanCategories { ids, bytes } => (
                "Confirm Deep Cleanup",
                format!(
                    "Delete files across {} category(s) (~{} reclaimable)? Passwords & logins stay safe.",
                    ids.len(),
                    format_bytes(*bytes)
                ),
                "Clean Now",
            ),
        };

        let mut confirmed = false;
        let mut cancelled = false;
        egui::Window::new(RichText::new(title).strong().color(ACCENT))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(accent_card_frame(RED))
            .show(ctx, |ui| {
                ui.set_max_width(390.0);
                ui.label(RichText::new(detail).size(12.5).color(TEXT_PRIMARY));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(danger_button(confirm_label)).clicked() {
                        confirmed = true;
                    }
                    if ui.add(subtle_button("Cancel")).clicked() {
                        cancelled = true;
                    }
                });
            });

        if confirmed {
            self.pending_confirm = None;
            match action {
                PendingConfirm::KillPid { pid, .. } => match kill_process(pid) {
                    Ok(()) => {
                        self.notify(format!("Terminated PID {pid}."), GREEN);
                        self.refresh_ports_async();
                    }
                    Err(e) => self.notify(format!("Kill failed: {e}"), RED),
                },
                PendingConfirm::ShredQuarantine { id, .. } => {
                    match QuarantineVault::open(self.paths.quarantine_dir.clone())
                        .and_then(|v| v.shred(&id))
                    {
                        Ok(()) => {
                            self.notify("Shredded quarantined file permanently.", GREEN);
                            self.refresh_vault_and_persistence();
                        }
                        Err(e) => self.notify(format!("Shred failed: {e}"), RED),
                    }
                }
                PendingConfirm::CleanCategories { ids, .. } => {
                    let res = clean_selected_categories(&ids, false);
                    self.notify(
                        format!(
                            "Cleaned {} files ({}), skipped {} in-use.",
                            res.removed_files,
                            format_bytes(res.reclaimed_bytes),
                            res.skipped_in_use
                        ),
                        GREEN,
                    );
                    self.last_clean_result = Some(res);
                    self.analyze_cleaner_async();
                }
            }
        } else if cancelled {
            self.pending_confirm = None;
        }
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_exit && self.tray.is_some()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        self.handle_keyboard_shortcuts(ctx);
        self.poll_background(ctx);
        self.render_top_bar(ctx);
        self.render_sidebar(ctx);
        self.render_confirm_modal(ctx);
        self.render_popup_modal(ctx);

        // Main docked rounded Fluent sheet (just like Microsoft PC Manager!)
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_DARK)
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(40, 46, 58)))
                    .corner_radius(CornerRadius {
                        nw: 12,
                        ne: 0,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(Margin::symmetric(16, 14)),
            )
            .show(ctx, |ui| {
                if let Some((msg, color, _)) = self.toast.clone() {
                    accent_card_frame(color).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&msg).strong().size(12.0).color(color));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.add(subtle_button("✕")).clicked() {
                                        self.toast = None;
                                    }
                                },
                            );
                        });
                    });
                    ui.add_space(8.0);
                }

                match self.tab {
                    Tab::Home => self.render_home(ui),
                    Tab::Protection => self.render_protection(ui),
                    Tab::Storage => self.render_storage(ui),
                    Tab::Apps => self.render_apps(ui),
                    Tab::AiTools => self.render_ai_tools(ui),
                    Tab::Restore => self.render_restore(ui),
                    Tab::Agents => self.render_agents(ui),
                    Tab::Settings => self.render_settings(ui),
                    Tab::Feedback => self.render_feedback(ui),
                }
            });

        let busy = self.scanning
            || self.boosting
            || self.analyzing_cleaner
            || self.loading_ports
            || self.loading_vault
            || self.gemini_busy
            || self.active_popup.is_some();
        ctx.request_repaint_after(Duration::from_secs(if busy { 0 } else { 2 }));
    }
}

// ── Reusable PC Manager UI components ──────────────────────────────────────────

fn rail_button(
    ui: &mut egui::Ui,
    tab: Tab,
    label: &str,
    active: bool,
    badge: usize,
) -> egui::Response {
    let size = Vec2::new(72.0, 56.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

    if resp.hovered() && !active {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(33, 39, 49));
    }
    if active {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(30, 39, 51));
        // Signature vertical sky-blue active pill on the left edge
        let pill = egui::Rect::from_min_size(
            egui::Pos2::new(rect.left() + 0.5, rect.top() + 12.0),
            Vec2::new(3.5, rect.height() - 24.0),
        );
        ui.painter()
            .rect_filled(pill, CornerRadius::same(2), ACCENT);
    }

    let color = if active { ACCENT } else { TEXT_PRIMARY };
    let icon_rect = egui::Rect::from_center_size(
        egui::Pos2::new(rect.center().x, rect.top() + 20.0),
        Vec2::splat(22.0),
    );
    match tab {
        Tab::Home => icons::draw_home(ui.painter(), icon_rect, color, active),
        Tab::Protection => icons::draw_shield(ui.painter(), icon_rect, color, active),
        Tab::Storage => icons::draw_storage(ui.painter(), icon_rect, color, active),
        Tab::Apps => icons::draw_apps(ui.painter(), icon_rect, color, active),
        Tab::AiTools => icons::draw_toolbox(ui.painter(), icon_rect, color, active),
        Tab::Restore => icons::draw_wrench(ui.painter(), icon_rect, color),
        Tab::Agents => icons::draw_robot(ui.painter(), icon_rect, color),
        Tab::Settings => icons::draw_settings(ui.painter(), icon_rect, color),
        Tab::Feedback => icons::draw_feedback(ui.painter(), icon_rect, color),
    }

    if badge > 0 {
        ui.painter().circle_filled(
            egui::Pos2::new(icon_rect.right() + 2.0, icon_rect.top() + 2.0),
            5.0,
            RED,
        );
    }

    let font = egui::FontId::proportional(10.5);
    ui.painter().text(
        egui::Pos2::new(rect.center().x, rect.bottom() - 12.0),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        color,
    );
    resp
}

fn vertical_stat_bar(
    ui: &mut egui::Ui,
    value: &str,
    caption: &str,
    frac: f32,
    color: Color32,
) {
    ui.horizontal(|ui| {
        let (bar, _) = ui.allocate_exact_size(Vec2::new(7.0, 42.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(bar, CornerRadius::same(4), Color32::from_rgb(66, 74, 88));
        let fill_h = (bar.height() * frac.clamp(0.08, 1.0)).max(6.0);
        let fill_rect = egui::Rect::from_min_max(
            egui::Pos2::new(bar.left(), bar.bottom() - fill_h),
            bar.max,
        );
        ui.painter()
            .rect_filled(fill_rect, CornerRadius::same(4), color);

        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.label(
                RichText::new(value)
                    .size(16.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.label(RichText::new(caption).size(12.0).color(TEXT_MUTED));
        });
    });
}

fn horizontal_bar(ui: &mut egui::Ui, frac: f32, color: Color32) {
    let w = ui.available_width();
    let (bar, _) = ui.allocate_exact_size(Vec2::new(w, 7.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(bar, CornerRadius::same(4), Color32::from_rgb(66, 74, 88));
    let fw = (w * frac.clamp(0.02, 1.0)).max(6.0);
    let fill = egui::Rect::from_min_size(bar.min, Vec2::new(fw, 7.0));
    ui.painter().rect_filled(fill, CornerRadius::same(4), color);
}

fn pc_tile(
    ui: &mut egui::Ui,
    title: &str,
    sub1: &str,
    sub2: &str,
    draw_icon: impl FnOnce(&egui::Painter, egui::Rect),
) -> bool {
    let desired = Vec2::new(ui.available_width(), 82.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let bg = if resp.hovered() {
        CARD_HOVER_BG
    } else {
        CARD_BG
    };
    let border = if resp.hovered() {
        BORDER_SUBTLE
    } else {
        BORDER_MUTED
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::same(10), bg);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );

    let inner = rect.shrink2(Vec2::new(15.0, 14.0));
    ui.painter().text(
        inner.left_top(),
        egui::Align2::LEFT_TOP,
        title,
        egui::FontId::proportional(14.5),
        TEXT_PRIMARY,
    );
    let icon_rect = egui::Rect::from_min_size(
        egui::Pos2::new(inner.right() - 23.0, inner.top()),
        Vec2::splat(22.0),
    );
    draw_icon(ui.painter(), icon_rect);

    ui.painter().text(
        egui::Pos2::new(inner.left(), inner.bottom() - 18.0),
        egui::Align2::LEFT_BOTTOM,
        sub1,
        egui::FontId::proportional(11.5),
        TEXT_MUTED,
    );
    ui.painter().text(
        inner.left_bottom(),
        egui::Align2::LEFT_BOTTOM,
        sub2,
        egui::FontId::proportional(12.0),
        ACCENT,
    );

    resp.clicked()
}

fn centered_accent_button(ui: &mut egui::Ui, label: &str, enabled: bool, height: f32) -> bool {
    let size = Vec2::new(ui.available_width(), height);
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let resp = if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    };
    let fill = if !enabled {
        Color32::from_rgb(76, 128, 150)
    } else if resp.is_pointer_button_down_on() {
        Color32::from_rgb(80, 190, 238)
    } else if resp.hovered() {
        Color32::from_rgb(138, 224, 255)
    } else {
        ACCENT
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::same(6), fill);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(14.0),
        BLACK,
    );
    enabled && resp.clicked()
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: &str, value_color: Color32) {
    compact_card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(label)
                .monospace()
                .size(10.0)
                .color(TEXT_MUTED),
        );
        ui.add_space(2.0);
        ui.label(
            RichText::new(value)
                .monospace()
                .strong()
                .size(19.0)
                .color(value_color),
        );
    });
}

fn shield_toggle_card(
    ui: &mut egui::Ui,
    title: &str,
    desc: &str,
    value: &mut bool,
    draw_icon: impl FnOnce(&egui::Painter, egui::Rect),
) -> bool {
    let mut changed = false;
    compact_card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            icons::icon(ui, 20.0, draw_icon);
            let text_w = (ui.available_width() - 62.0).max(110.0);
            ui.allocate_ui_with_layout(
                Vec2::new(text_w, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(title).strong().color(TEXT_PRIMARY)).wrap(),
                    );
                    ui.add(
                        egui::Label::new(RichText::new(desc).size(11.0).color(TEXT_MUTED)).wrap(),
                    );
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Sleek Windows Fluent pill toggle switch
                let (sw_rect, sw_resp) =
                    ui.allocate_exact_size(Vec2::new(40.0, 20.0), egui::Sense::click());
                let sw_resp = sw_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                let track_col = if *value {
                    ACCENT
                } else {
                    Color32::from_rgb(66, 74, 88)
                };
                ui.painter()
                    .rect_filled(sw_rect, CornerRadius::same(10), track_col);
                let knob_x = if *value {
                    sw_rect.right() - 10.0
                } else {
                    sw_rect.left() + 10.0
                };
                let knob_col = if *value { BLACK } else { Color32::WHITE };
                ui.painter().circle_filled(
                    egui::Pos2::new(knob_x, sw_rect.center().y),
                    7.0,
                    knob_col,
                );
                if sw_resp.clicked() {
                    *value = !*value;
                    changed = true;
                }
            });
        });
    });
    ui.add_space(6.0);
    changed
}

fn collect_telemetry() -> SystemTelemetry {
    let mut sys = System::new();
    sys.refresh_memory();
    let total_mem = sys.total_memory().max(1);
    let used_mem = sys.used_memory();
    let mem_usage_pct = ((used_mem as f64 / total_mem as f64) * 100.0).round() as u32;

    let rss_mb = get_current_pid()
        .ok()
        .and_then(|pid| {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[Pid::from_u32(pid.as_u32())]),
                true,
                ProcessRefreshKind::nothing().with_memory(),
            );
            sys.process(pid)
                .map(|p| p.memory() as f64 / (1024.0 * 1024.0))
        })
        .unwrap_or(0.0);

    let disks = Disks::new_with_refreshed_list();
    let primary = disks
        .iter()
        .find(|d| {
            let m = d.mount_point().to_string_lossy();
            m == "C:\\" || m == "/"
        })
        .or_else(|| disks.iter().next());

    let (disk_label, disk_used_gb, disk_total_gb) = match primary {
        Some(d) => {
            let mount = d.mount_point().to_string_lossy();
            let label = if mount.starts_with("C:") {
                "Local Disk (C:)".to_string()
            } else {
                format!("System ({})", mount.trim_end_matches('\\'))
            };
            let total = d.total_space() as f64 / (1024.0 * 1024.0 * 1024.0);
            let avail = d.available_space() as f64 / (1024.0 * 1024.0 * 1024.0);
            (label, (total - avail).max(0.0), total)
        }
        None => ("Local Disk".to_string(), 0.0, 0.0),
    };

    SystemTelemetry {
        rss_mb,
        mem_usage_pct: mem_usage_pct.min(100),
        disk_label,
        disk_used_gb,
        disk_total_gb,
    }
}

fn parse_cli_flags() -> (bool, Option<(Tab, Option<ProtectionSubTab>)>) {
    let args: Vec<String> = std::env::args().collect();
    let minimized = args.iter().any(|a| a == "--minimized");
    let mut start_tab = None;
    for i in 0..args.len() {
        if args[i] == "--start-tab" {
            if let Some(val) = args.get(i + 1) {
                start_tab = match val.to_ascii_lowercase().as_str() {
                    "home" | "overview" => Some((Tab::Home, None)),
                    "scanner" => Some((Tab::Protection, Some(ProtectionSubTab::Scanner))),
                    "shields" | "protection" => {
                        Some((Tab::Protection, Some(ProtectionSubTab::Shields)))
                    }
                    "storage" | "cleaner" => Some((Tab::Storage, None)),
                    "apps" | "ports" | "network" => Some((Tab::Apps, None)),
                    "ai" | "assistant" => Some((Tab::AiTools, None)),
                    "restore" | "vault" | "quarantine" => Some((Tab::Restore, None)),
                    "agents" | "activity" | "alerts" => Some((Tab::Agents, None)),
                    "settings" => Some((Tab::Settings, None)),
                    "feedback" | "about" => Some((Tab::Feedback, None)),
                    _ => None,
                };
            }
        }
    }
    (minimized, start_tab)
}

fn notify_existing_instance() -> bool {
    let addr: std::net::SocketAddr = SINGLE_INSTANCE_ADDR.parse().expect("valid loopback addr");
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
        let _ = stream.write_all(b"WAKE");
        let _ = stream.flush();
        return true;
    }
    false
}

/// Immediately restores and focuses the real `"AegisRust PC Manager"` window at the OS level
/// AND requests an egui repaint. Works reliably even while the window is hidden (`SW_HIDE`)
/// and Windows has paused `WM_PAINT` / `eframe::App::update()`.
fn force_show_app_window(ctx: &egui::Context) {
    #[cfg(target_os = "windows")]
    win32_show_own_main_window();

    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.request_repaint();
}

#[cfg(target_os = "windows")]
fn win32_show_own_main_window() {
    use core::ffi::c_void;
    type Hwnd = *mut c_void;
    type Bool = i32;
    type Lparam = isize;
    type EnumProc = extern "system" fn(Hwnd, Lparam) -> Bool;

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(cb: EnumProc, lparam: Lparam) -> Bool;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: Hwnd, buf: *mut u16, max_count: i32) -> i32;
        fn ShowWindow(hwnd: Hwnd, cmd_show: i32) -> Bool;
        fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
        fn BringWindowToTop(hwnd: Hwnd) -> Bool;
    }

    extern "system" fn enum_cb(hwnd: Hwnd, lparam: Lparam) -> Bool {
        let target_pid = lparam as u32;
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == target_pid {
                let mut buf = [0u16; 128];
                let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
                if len > 0 {
                    let title = String::from_utf16_lossy(&buf[..len as usize]);
                    if title.starts_with("AegisRust PC Manager") {
                        const SW_SHOW: i32 = 5;
                        const SW_RESTORE: i32 = 9;
                        ShowWindow(hwnd, SW_SHOW);
                        ShowWindow(hwnd, SW_RESTORE);
                        BringWindowToTop(hwnd);
                        SetForegroundWindow(hwnd);
                        return 0;
                    }
                }
            }
        }
        1
    }

    let my_pid = std::process::id() as Lparam;
    unsafe {
        EnumWindows(enum_cb, my_pid);
    }
}

fn load_app_icon() -> egui::IconData {
    egui::IconData {
        rgba: include_bytes!("../../../assets/icon_64.rgba").to_vec(),
        width: 64,
        height: 64,
    }
}

fn main() -> eframe::Result<()> {
    let (minimized, start_tab) = parse_cli_flags();
    if start_tab.is_none() && notify_existing_instance() {
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AegisRust PC Manager")
            .with_icon(load_app_icon())
            .with_visible(!minimized)
            .with_inner_size([520.0, 760.0])
            .with_min_inner_size([460.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native(
        "AegisRust PC Manager",
        options,
        Box::new(move |cc| Ok(Box::new(AegisApp::new(cc, minimized, start_tab)))),
    )
}

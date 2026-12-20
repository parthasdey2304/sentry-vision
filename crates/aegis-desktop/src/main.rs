#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod gemini;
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
use sysinfo::{get_current_pid, Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use theme::*;
use tray::{SystemTray, TrayAction, TrayStatus};

const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024 * 1024;
const SINGLE_INSTANCE_ADDR: &str = "127.0.0.1:47321";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Scanner,
    Shields,
    NetworkGuard,
    Activity,
    Quarantine,
    Cleaner,
    SettingsAi,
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
}

enum BgMessage {
    ScanDone(ScanReport),
    CleanerDone(Vec<CleanerCategorySummary>),
    PortsDone(Vec<PortEntry>),
    VaultPersistenceDone(Vec<QuarantineRecord>, Vec<PersistenceEntry>),
    GeminiDone(GeminiReply),
    IdsAlert(IdsEvent),
    PopupAlert(SecurityAlertEvent),
    WakeWindow,
}

struct AegisApp {
    tab: Tab,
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
    rss_mb: f64,
    last_rss_poll: Instant,
    last_ids_poll: Instant,
    toast: Option<(String, Color32, Instant)>,

    // Scanner state
    scan_path_input: String,
    scanning: bool,
    last_report: Option<ScanReport>,
    findings: Vec<ScanFinding>,

    // Network Guard state
    ports: Vec<PortEntry>,
    port_filter: String,
    suspicious_only: bool,
    loading_ports: bool,

    // Cleaner state
    cleaner_cats: Vec<CleanerCategorySummary>,
    selected_cats: HashSet<String>,
    analyzing_cleaner: bool,
    last_clean_result: Option<CleanResult>,

    // Vault & Startup state
    quarantine: Vec<QuarantineRecord>,
    persistence: Vec<PersistenceEntry>,
    loading_vault: bool,

    // AI Assistant state
    chat: Vec<ChatMessage>,
    chat_input: String,
    gemini_busy: bool,
    offline_notice: Option<String>,
}

impl AegisApp {
    fn new(cc: &eframe::CreationContext<'_>, start_minimized: bool, start_tab: Option<Tab>) -> Self {
        apply_neo_brutalist_theme(&cc.egui_ctx);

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

        // Single-instance wake listener so launching aegisrust twice focuses this window.
        let wake_tx = bg_tx.clone();
        if let Ok(listener) = TcpListener::bind(SINGLE_INSTANCE_ADDR) {
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut s = stream;
                    let mut buf = [0u8; 16];
                    if s.read(&mut buf).is_ok() {
                        let _ = wake_tx.send(BgMessage::WakeWindow);
                    }
                }
            });
        }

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

        let default_scan = paths
            .downloads_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| std::env::temp_dir().display().to_string());

        let tray = SystemTray::new();
        if start_minimized && tray.is_some() {
            cc.egui_ctx
                .send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        let autostart_active = is_autostart_enabled();
        let mut app = Self {
            tab: start_tab.unwrap_or(Tab::Overview),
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
            rss_mb: current_rss_mb(),
            last_rss_poll: Instant::now(),
            last_ids_poll: Instant::now() - Duration::from_secs(10),
            toast: None,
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
                text: "I am the AegisRust AI Security Assistant powered by Google Gemini. Add your Gemini API key below (or set GEMINI_API_KEY) for live multi-turn security chat with real system context. If there is no internet, I will tell you right away and offline quick-checks keep working locally.".to_string(),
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
        self.realtime_flag
            .store(self.config.realtime_guard && self.paused_until.is_none(), Ordering::Relaxed);
        let _ = self.config.save(&self.config_path);
    }

    fn notify(&mut self, msg: impl Into<String>, color: Color32) {
        self.toast = Some((msg.into(), color, Instant::now()));
    }

    fn push_ids_event(&mut self, ev: IdsEvent) {
        if self.tab != Tab::Activity && matches!(ev.severity, AlertSeverity::High | AlertSeverity::Critical) {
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
            "OS: {} ({})\nRAM RSS: {:.1} MB\nActive sockets: {} ({} suspicious)\nFlagged scan findings: {}\nQuarantined items: {}\nReclaimable junk: {}\nStartup items ({}): {}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            self.rss_mb,
            self.ports.len(),
            susp_ports,
            self.findings.len(),
            self.quarantine.len(),
            format_bytes(reclaim),
            self.persistence.len(),
            startup_names.join(", ")
        )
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
            let reply = self.answer_assistant(self.chat.last().map(|m| m.text.as_str()).unwrap_or(""));
            self.chat.push(ChatMessage {
                is_user: false,
                text: format!("[Offline mode — add a Gemini API key in Settings & AI for live Gemini chat]\n\n{reply}"),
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

    fn handle_popup_decision(&mut self, event: SecurityAlertEvent, action: AlertAction) {
        self.active_popup = None;
        match action {
            AlertAction::BlockAndKill => {
                if let Some(pid) = event.pid {
                    match kill_process(pid) {
                        Ok(()) => self.notify(format!("Blocked & terminated PID {pid}."), GREEN),
                        Err(e) => self.notify(format!("Kill failed: {e}"), RED),
                    }
                } else {
                    self.notify("Alert blocked.", GREEN);
                }
            }
            AlertAction::QuarantineFile => {
                if let Some(path) = event.file_path {
                    match QuarantineVault::open(self.paths.quarantine_dir.clone())
                        .and_then(|v| v.quarantine_file(&path, event.summary, event.category))
                    {
                        Ok(_) => {
                            self.notify("Encrypted & quarantined flagged file.", GREEN);
                            self.refresh_vault_and_persistence();
                        }
                        Err(e) => self.notify(format!("Quarantine failed: {e}"), RED),
                    }
                }
            }
            AlertAction::AllowOnce => {
                self.notify("Allowed once.", YELLOW);
            }
            AlertAction::TrustApp => {
                if let Some(name) = event.app_name {
                    if !self.config.trusted_apps.contains(&name) {
                        self.config.trusted_apps.push(name.clone());
                        self.persist_config();
                    }
                    self.notify(format!("Added '{name}' to trusted apps."), GREEN);
                }
            }
        }
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        // Handle single-instance & tray actions
        if let Some(tray) = &self.tray {
            if let Some(action) = tray.poll_action() {
                match action {
                    TrayAction::OpenDashboard => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    TrayAction::ScanDownloads => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        self.tab = Tab::Scanner;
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
                            self.notify("Real-time shield paused for 15 minutes.", YELLOW);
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
                            YELLOW,
                        );
                    }
                    TrayAction::Quit => {
                        self.allow_exit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }

        // Auto-resume after 15m pause expires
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
                    self.scanning = false;
                    if threats == 0 {
                        self.notify("Scan complete — zero threats detected.", GREEN);
                    } else {
                        self.notify(format!("Scan flagged {threats} threat(s)!"), RED);
                        self.push_ids_event(IdsEvent {
                            at: Local::now(),
                            severity: AlertSeverity::High,
                            source: "On-Demand Scanner".to_string(),
                            message: format!("Scan detected {threats} suspicious/malicious file(s)."),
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
                            self.chat.push(ChatMessage { is_user: false, text });
                        }
                        GeminiReply::NoInternet(msg) => {
                            self.offline_notice = Some(msg.clone());
                            self.chat.push(ChatMessage { is_user: false, text: msg });
                            self.notify("No internet connection — cannot reach Gemini AI.", RED);
                        }
                        GeminiReply::NoApiKey(msg) | GeminiReply::ApiError(msg) => {
                            self.chat.push(ChatMessage { is_user: false, text: msg });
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
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        self.active_popup = Some(ActivePopup {
                            event: ev,
                            opened_at: Instant::now(),
                            countdown_secs: 30,
                        });
                    }
                }
                BgMessage::WakeWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
            }
        }

        // Handle 30s countdown auto-block on active security popup
        let expired_event = self.active_popup.as_ref().and_then(|p| {
            if p.opened_at.elapsed().as_secs() >= p.countdown_secs {
                Some(p.event.clone())
            } else {
                None
            }
        });
        if let Some(ev) = expired_event {
            self.handle_popup_decision(ev, AlertAction::BlockAndKill);
        }

        // Update dynamic system tray badge color
        let active_threats = self.findings.len()
            + self
                .ports
                .iter()
                .filter(|p| !p.suspicious_reasons.is_empty())
                .count();
        if let Some(tray) = &mut self.tray {
            let status = if active_threats > 0 || self.active_popup.is_some() {
                TrayStatus::Threat
            } else if self.scanning {
                TrayStatus::Scanning
            } else if self.paused_until.is_some() || !self.config.realtime_guard {
                TrayStatus::Warning
            } else {
                TrayStatus::Protected
            };
            tray.set_status(status);
        }

        if self.last_rss_poll.elapsed() >= Duration::from_secs(2) {
            self.rss_mb = current_rss_mb();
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
        let mut jump: Option<Tab> = None;
        ctx.input(|i| {
            if i.modifiers.ctrl {
                if i.key_pressed(egui::Key::Num1) { jump = Some(Tab::Overview); }
                if i.key_pressed(egui::Key::Num2) { jump = Some(Tab::Scanner); }
                if i.key_pressed(egui::Key::Num3) { jump = Some(Tab::Shields); }
                if i.key_pressed(egui::Key::Num4) { jump = Some(Tab::NetworkGuard); }
                if i.key_pressed(egui::Key::Num5) { jump = Some(Tab::Activity); }
                if i.key_pressed(egui::Key::Num6) { jump = Some(Tab::Quarantine); }
                if i.key_pressed(egui::Key::Num7) { jump = Some(Tab::Cleaner); }
                if i.key_pressed(egui::Key::Num8) { jump = Some(Tab::SettingsAi); }
            }
            if i.key_pressed(egui::Key::Escape) {
                self.pending_confirm = None;
            }
        });
        if let Some(t) = jump {
            self.switch_tab(t);
        }
    }

    fn switch_tab(&mut self, t: Tab) {
        self.tab = t;
        if t == Tab::Activity {
            self.unread_alerts = 0;
        } else if t == Tab::NetworkGuard {
            self.refresh_ports_async();
        } else if t == Tab::Quarantine {
            self.refresh_vault_and_persistence();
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
                self.notify("Encrypted & moved file to AES-256-GCM Quarantine Vault.", GREEN);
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
                "LIVE SECURITY SUMMARY\n• Memory: {:.1} MB RSS\n• Active sockets: {} ({} suspicious)\n• Flagged findings: {}\n• Quarantine items: {}\n• Startup entries: {}\n• Reclaimable junk: {}",
                self.rss_mb, self.ports.len(), susp_ports.len(), self.findings.len(),
                self.quarantine.len(), self.persistence.len(), format_bytes(reclaim)
            );
        }
        if q.contains("port") || q.contains("4444") {
            return if susp_ports.is_empty() {
                "No suspicious reverse-shell or C2 ports are active right now.".to_string()
            } else {
                format!("{} suspicious socket(s) flagged — check Network Guard (Ctrl+4).", susp_ports.len())
            };
        }
        if q.contains("startup") || q.contains("persist") {
            return format!(
                "{} startup/persistence item(s) detected. Check Quarantine & Startup (Ctrl+6).",
                self.persistence.len()
            );
        }
        if q.contains("clean") || q.contains("junk") {
            let total: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
            return format!("System Cleaner found {} reclaimable. Open Cleaner (Ctrl+7).", format_bytes(total));
        }
        "Offline assistant checked your live telemetry. Add a Gemini API key in Settings & AI (Ctrl+8) for full conversational responses.".to_string()
    }

    fn render_popup_modal(&mut self, ctx: &egui::Context) {
        let Some(popup) = self.active_popup.as_ref() else {
            return;
        };
        let ev = popup.event.clone();
        let remaining = popup
            .countdown_secs
            .saturating_sub(popup.opened_at.elapsed().as_secs());

        let mut decision: Option<AlertAction> = None;
        egui::Window::new(
            RichText::new(format!("⚠ SECURITY ALERT ({:?})", ev.severity))
                .strong()
                .color(RED),
        )
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .frame(threat_card_frame())
        .show(ctx, |ui| {
            ui.set_max_width(480.0);
            ui.label(RichText::new(&ev.action_attempted).size(15.0).strong().color(TEXT_PRIMARY));
            ui.add_space(4.0);
            ui.label(RichText::new(&ev.summary).size(12.5).color(TEXT_MUTED));
            ui.add_space(6.0);
            if let Some(app) = &ev.app_name {
                ui.label(RichText::new(format!("App: {app}")).monospace().color(YELLOW));
            }
            if let Some(pid) = ev.pid {
                ui.label(RichText::new(format!("PID: {pid}")).monospace().color(YELLOW));
            }
            if let Some(path) = &ev.file_path {
                ui.label(RichText::new(format!("Path: {}", path.display())).monospace().size(11.0).color(TEXT_PRIMARY));
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("Auto-blocking in {remaining}s if no action selected."))
                    .monospace()
                    .size(11.5)
                    .color(YELLOW),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.add(danger_button("BLOCK & KILL")).clicked() {
                    decision = Some(AlertAction::BlockAndKill);
                }
                if ev.file_path.is_some() && ui.add(primary_button("QUARANTINE")).clicked() {
                    decision = Some(AlertAction::QuarantineFile);
                }
                if ui.button("ALLOW ONCE").clicked() {
                    decision = Some(AlertAction::AllowOnce);
                }
                if ev.app_name.is_some() && ui.add(success_button("TRUST APP")).clicked() {
                    decision = Some(AlertAction::TrustApp);
                }
            });
        });

        if let Some(action) = decision {
            self.handle_popup_decision(ev, action);
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_confirm.clone() else {
            return;
        };
        let (title, detail, confirm_label) = match &action {
            PendingConfirm::KillPid { pid, process } => (
                "Confirm Process Termination",
                format!("Force-terminate PID {pid} ({process})? Unsaved work will be lost."),
                "KILL PID",
            ),
            PendingConfirm::ShredQuarantine { original_name, .. } => (
                "Confirm Permanent Shred",
                format!("Permanently overwrite and delete '{original_name}'? This cannot be undone."),
                "SHRED PERMANENTLY",
            ),
            PendingConfirm::CleanCategories { ids, bytes } => (
                "Confirm System Clean",
                format!("Delete files across {} category(s) (~{} reclaimable)? Passwords/logins are untouched.", ids.len(), format_bytes(*bytes)),
                "CLEAN NOW",
            ),
        };

        let mut confirmed = false;
        let mut cancelled = false;
        egui::Window::new(RichText::new(title).strong().color(YELLOW))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(accent_card_frame(RED))
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                ui.label(RichText::new(detail).size(12.5).color(TEXT_PRIMARY));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(danger_button(confirm_label)).clicked() { confirmed = true; }
                    if ui.button("CANCEL").clicked() { cancelled = true; }
                });
            });

        if confirmed {
            self.pending_confirm = None;
            match action {
                PendingConfirm::KillPid { pid, .. } => match kill_process(pid) {
                    Ok(()) => { self.notify(format!("Terminated PID {pid}."), GREEN); self.refresh_ports_async(); }
                    Err(e) => self.notify(format!("Kill failed: {e}"), RED),
                },
                PendingConfirm::ShredQuarantine { id, .. } => {
                    match QuarantineVault::open(self.paths.quarantine_dir.clone()).and_then(|v| v.shred(&id)) {
                        Ok(()) => { self.notify("Shredded quarantined file permanently.", GREEN); self.refresh_vault_and_persistence(); }
                        Err(e) => self.notify(format!("Shred failed: {e}"), RED),
                    }
                }
                PendingConfirm::CleanCategories { ids, .. } => {
                    let res = clean_selected_categories(&ids, false);
                    self.notify(format!("Cleaned {} files ({}), skipped {} in-use.", res.removed_files, format_bytes(res.reclaimed_bytes), res.skipped_in_use), GREEN);
                    self.last_clean_result = Some(res);
                    self.analyze_cleaner_async();
                }
            }
        } else if cancelled {
            self.pending_confirm = None;
        }
    }

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(225.0)
            .frame(
                egui::Frame::new()
                    .fill(SIDEBAR_BG)
                    .stroke(Stroke::new(2.0_f32, BORDER_MUTED))
                    .inner_margin(Margin::symmetric(14, 16)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect.translate(Vec2::new(2.0, 2.0)), CornerRadius::same(2), BLACK);
                    ui.painter().rect(rect, CornerRadius::same(2), YELLOW, Stroke::new(2.0_f32, BLACK), egui::StrokeKind::Inside);
                    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, "A", egui::FontId::proportional(20.0), BLACK);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("AegisRust").size(17.0).strong().color(TEXT_PRIMARY));
                        ui.label(RichText::new(format!("v{} • {}", env!("CARGO_PKG_VERSION"), std::env::consts::OS)).monospace().size(10.5).color(GREEN));
                    });
                });

                ui.add_space(14.0);

                let act_label = if self.unread_alerts > 0 {
                    format!("Activity & Alerts ({})", self.unread_alerts)
                } else {
                    "Activity & Alerts".to_string()
                };
                let nav = [
                    (Tab::Overview, "Overview".to_string()),
                    (Tab::Scanner, "Scanner".to_string()),
                    (Tab::Shields, "Real-Time Shields".to_string()),
                    (Tab::NetworkGuard, "Network Guard".to_string()),
                    (Tab::Activity, act_label),
                    (Tab::Quarantine, "Quarantine".to_string()),
                    (Tab::Cleaner, "System Cleaner".to_string()),
                    (Tab::SettingsAi, "Settings & AI".to_string()),
                ];

                for (id, label) in nav {
                    let active = self.tab == id;
                    let fill = if active { YELLOW } else { PANEL_BG };
                    let fg = if active { BLACK } else { TEXT_PRIMARY };
                    let btn = egui::Button::new(RichText::new(label).color(fg).strong().size(12.5))
                        .fill(fill)
                        .stroke(Stroke::new(2.0_f32, if active { BLACK } else { BORDER_MUTED }))
                        .corner_radius(CornerRadius::same(2))
                        .min_size(Vec2::new(ui.available_width(), 34.0));
                    if ui.add(btn).clicked() {
                        self.switch_tab(id);
                    }
                    ui.add_space(3.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("RAM RSS").monospace().size(11.0).color(TEXT_MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(RichText::new(format!("{:.1} MB", self.rss_mb)).monospace().strong().size(11.5).color(GREEN));
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("SOCKETS").monospace().size(11.0).color(TEXT_MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(RichText::new(self.ports.len().to_string()).monospace().size(11.5).color(TEXT_PRIMARY));
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("SIGNATURES").monospace().size(11.0).color(TEXT_MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(RichText::new(self.engine.signature_count().to_string()).monospace().size(11.5).color(TEXT_PRIMARY));
                            });
                        });
                    });
                });
            });
    }

    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let active_threats = self.findings.len()
            + self.ports.iter().filter(|p| !p.suspicious_reasons.is_empty()).count();
        let paused = self.paused_until.is_some() || !self.config.realtime_guard;
        let (banner_col, badge) = if active_threats > 0 {
            (RED, "▲ THREAT ATTENTION")
        } else if paused {
            (YELLOW, "⏸ SHIELD PAUSED")
        } else {
            (GREEN, "● PROTECTED")
        };

        accent_card_frame(banner_col).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(badge).monospace().strong().size(12.0).color(banner_col));
                    ui.label(RichText::new("AegisRust Real-Time Endpoint Shield").size(22.0).strong().color(TEXT_PRIMARY));
                    ui.label(RichText::new("Pure Rust desktop • System tray • Persistence diff • Canary & EDR • Zero Electron").size(12.0).color(TEXT_MUTED));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(primary_button("SCAN DOWNLOADS")).clicked() {
                        self.switch_tab(Tab::Scanner);
                        if let Some(dl) = self.paths.downloads_dir.clone() {
                            self.start_scan(dl);
                        }
                    }
                    if ui.button(if self.paused_until.is_some() { "RESUME" } else { "PAUSE 15M" }).clicked() {
                        if self.paused_until.is_some() {
                            self.paused_until = None;
                        } else {
                            self.paused_until = Some(Instant::now() + Duration::from_secs(15 * 60));
                        }
                        self.persist_config();
                    }
                });
            });
        });

        ui.add_space(10.0);
        let reclaim: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
        ui.columns(4, |cols| {
            metric_card(&mut cols[0], "RAM FOOTPRINT", &format!("{:.1} MB", self.rss_mb), GREEN);
            metric_card(&mut cols[1], "ACTIVE SOCKETS", &self.ports.len().to_string(), TEXT_PRIMARY);
            metric_card(&mut cols[2], "ACTIVE ALERTS", &active_threats.to_string(), if active_threats == 0 { GREEN } else { RED });
            metric_card(&mut cols[3], "RECLAIMABLE JUNK", &format_bytes(reclaim), YELLOW);
        });

        ui.add_space(10.0);
        ui.label(RichText::new("Recent Activity Feed").size(15.0).strong().color(TEXT_PRIMARY));
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                let snapshot = self.ids_events.lock().map(|l| l.clone()).unwrap_or_default();
                for ev in snapshot.iter().take(12) {
                    let col = match ev.severity {
                        AlertSeverity::Critical | AlertSeverity::High => RED,
                        AlertSeverity::Medium => YELLOW,
                        _ => GREEN,
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(ev.at.format("%H:%M:%S").to_string()).monospace().size(11.0).color(TEXT_MUTED));
                        ui.label(RichText::new(format!("[{}]", ev.source)).monospace().strong().size(11.0).color(col));
                        ui.label(RichText::new(&ev.message).size(12.0).color(TEXT_PRIMARY));
                    });
                }
            });
        });
    }

    fn render_shields(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Real-Time Protection Shields").size(20.0).strong().color(TEXT_PRIMARY));
        ui.label(RichText::new("All changes persist atomically to config.json and take effect immediately.").size(12.0).color(TEXT_MUTED));
        ui.add_space(8.0);

        let mut toggled = false;
        toggled |= shield_toggle_card(ui, "Downloads & Hot-Folder Guard", "Watches Downloads, Desktop & Startup via OS file events + Mark-of-the-Web checks", &mut self.config.realtime_guard);
        toggled |= shield_toggle_card(ui, "OS Settings, Registry & Persistence Guard", "Diff-watches hosts file, Startup folders, XDG autostart, systemd units, and Run keys", &mut self.config.persistence_guard);
        toggled |= shield_toggle_card(ui, "Process & Behavior EDR Guard", "Detects suspicious parent->child process chains (e.g. Office spawning PowerShell)", &mut self.config.edr_guard);
        toggled |= shield_toggle_card(ui, "Ransomware Canary & Burst Shield", "Deploys decoy canary files in Documents/Desktop and flags rapid high-entropy writes", &mut self.config.ransomware_shield);
        toggled |= shield_toggle_card(ui, "Network & Sniffer IDS Guard", "Monitors live TCP/UDP sockets, C2 ports, LOLBin cmdlines & packet capture tools", &mut self.config.netguard_active);
        toggled |= shield_toggle_card(ui, "Webcam / Mic Privacy Alert (Pending OS Hook)", "Setting is saved; live OS handle hooking is tracked in CRITICAL_GAP_ANALYSIS.md", &mut self.config.webcam_alert);

        if toggled {
            self.persist_config();
            self.notify("Shield settings saved to config.json.", GREEN);
        }
    }

    fn render_scanner(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Live Downloads & On-Demand Scanner").size(20.0).strong().color(TEXT_PRIMARY));
        ui.label(RichText::new("Streaming SHA-256 + bounded ZIP/Office archive scan + Shannon entropy + LOLBin/EICAR rules").size(12.0).color(TEXT_MUTED));
        ui.add_space(8.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.scan_path_input)
                        .desired_width((ui.available_width() - 230.0).max(200.0))
                        .hint_text("Select or type a folder or file path...")
                        .font(egui::FontId::monospace(12.0)),
                );
                if ui.button("BROWSE...").clicked() {
                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        self.scan_path_input = folder.display().to_string();
                    }
                }
                if ui.add_enabled(!self.scanning && !self.scan_path_input.trim().is_empty(), primary_button(if self.scanning { "SCANNING..." } else { "SCAN NOW" })).clicked() {
                    self.start_scan(PathBuf::from(self.scan_path_input.trim()));
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if let Some(dl) = self.paths.downloads_dir.clone() {
                    if ui.add_enabled(!self.scanning, egui::Button::new("Scan Downloads")).clicked() { self.start_scan(dl); }
                }
                if let Some(desk) = dirs::desktop_dir() {
                    if ui.add_enabled(!self.scanning, egui::Button::new("Scan Desktop")).clicked() { self.start_scan(desk); }
                }
                if ui.add_enabled(!self.scanning, egui::Button::new("Scan Temp")).clicked() { self.start_scan(std::env::temp_dir()); }
                if self.scanning {
                    ui.spinner();
                    ui.label(RichText::new("Scanning files with bounded RAM...").color(YELLOW));
                }
            });
        });

        if let Some(report) = &self.last_report {
            ui.add_space(6.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(format!("LAST SCAN: {} files • {} • {} skipped • {} threat(s) • {} read error(s)", report.scanned_files, format_bytes(report.total_bytes), report.skipped_files, self.findings.len(), report.errors.len()))
                        .monospace().size(12.0).color(if self.findings.is_empty() { GREEN } else { RED }),
                );
            });
        }

        ui.add_space(8.0);
        ui.label(RichText::new(format!("Flagged Findings ({})", self.findings.len())).size(15.0).strong().color(TEXT_PRIMARY));

        let mut to_quarantine: Option<usize> = None;
        ScrollArea::vertical().show(ui, |ui| {
            if self.findings.is_empty() {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("No threats detected. Click Scan Downloads / Desktop / Temp or browse to any path.").color(TEXT_MUTED));
                });
            }
            for (idx, f) in self.findings.iter().enumerate() {
                threat_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(format!("[{:?}] {}", f.severity, f.path.display())).monospace().strong().color(RED));
                            ui.label(RichText::new(format!("sha256={} | format={} | entropy={:.2}/8.00 | rules={}", f.short_hash(), f.binary_format, f.entropy, f.matched_rules.join(", "))).monospace().size(11.0).color(TEXT_MUTED));
                            for r in &f.reasons {
                                ui.label(RichText::new(format!("• {r}")).size(11.5).color(TEXT_PRIMARY));
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(danger_button("QUARANTINE")).clicked() { to_quarantine = Some(idx); }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });
        if let Some(idx) = to_quarantine { self.quarantine_finding(idx); }
    }

    fn render_network_guard(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Network Guard & Outbound Firewall").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(RichText::new("Live TCP/UDP sockets mapped to PIDs & executable paths. Blocking invokes OS firewall (requires Admin/root).").size(12.0).color(TEXT_MUTED));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(!self.loading_ports, primary_button(if self.loading_ports { "REFRESHING..." } else { "REFRESH" })).clicked() {
                    self.refresh_ports_async();
                }
            });
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.port_filter).hint_text("Filter by process, port, IP, or PID...").desired_width(300.0).font(egui::FontId::monospace(12.0)));
            ui.checkbox(&mut self.suspicious_only, "Suspicious only");
        });
        ui.add_space(6.0);

        let filter = self.port_filter.to_ascii_lowercase();
        let mut kill_target: Option<(u32, String)> = None;
        let mut block_target: Option<String> = None;

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("ports_grid").striped(true).spacing(Vec2::new(12.0, 6.0)).show(ui, |ui| {
                    for hdr in ["PROTO", "LOCAL", "REMOTE", "PID", "PROCESS", "STATE", "ACTIONS"] {
                        ui.label(RichText::new(hdr).monospace().strong().size(11.0).color(YELLOW));
                    }
                    ui.end_row();
                    for p in &self.ports {
                        if self.suspicious_only && p.suspicious_reasons.is_empty() { continue; }
                        let proc_name = p.process_name.as_deref().unwrap_or("-");
                        let local = format!("{}:{}", p.local_addr, p.local_port);
                        let remote = p.remote_addr.as_ref().map(|a| format!("{a}:{}", p.remote_port.unwrap_or(0))).unwrap_or_else(|| "-".to_string());
                        let pid_str = p.pid.map(|x| x.to_string()).unwrap_or_else(|| "-".to_string());
                        if !filter.is_empty() && !format!("{local} {remote} {proc_name} {pid_str} {}", p.protocol).to_ascii_lowercase().contains(&filter) {
                            continue;
                        }
                        let col = if p.suspicious_reasons.is_empty() { TEXT_PRIMARY } else { RED };
                        ui.label(RichText::new(&p.protocol).monospace().size(11.5).color(col));
                        ui.label(RichText::new(local).monospace().size(11.5).color(col));
                        ui.label(RichText::new(remote).monospace().size(11.5).color(TEXT_MUTED));
                        ui.label(RichText::new(pid_str).monospace().size(11.5).color(col));
                        ui.label(RichText::new(proc_name).monospace().size(11.5).color(col));
                        ui.label(RichText::new(&p.state).monospace().size(11.0).color(TEXT_MUTED));
                        ui.horizontal(|ui| {
                            if let Some(pid) = p.pid {
                                if pid > 4 {
                                    if ui.add(danger_button("KILL")).clicked() { kill_target = Some((pid, proc_name.to_string())); }
                                    if let Some(exe) = &p.exe_path {
                                        if ui.button("BLOCK").clicked() { block_target = Some(exe.clone()); }
                                    }
                                } else {
                                    ui.label(RichText::new("SYSTEM").monospace().size(10.0).color(TEXT_MUTED));
                                }
                            } else {
                                ui.label("-");
                            }
                        });
                        ui.end_row();
                    }
                });
            });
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

    fn render_activity(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Live Activity & Security Alerts").size(20.0).strong().color(TEXT_PRIMARY));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("CLEAR LOG").clicked() {
                    if let Ok(mut list) = self.ids_events.lock() { list.clear(); }
                }
            });
        });
        ui.horizontal(|ui| {
            for (lbl, sev) in [("All", None), ("Critical", Some(AlertSeverity::Critical)), ("High", Some(AlertSeverity::High)), ("Medium", Some(AlertSeverity::Medium)), ("Info", Some(AlertSeverity::Info))] {
                let selected = self.activity_filter == sev;
                if ui.add(egui::Button::new(RichText::new(lbl).color(if selected { BLACK } else { TEXT_PRIMARY }).strong()).fill(if selected { YELLOW } else { PANEL_BG }).stroke(Stroke::new(1.5_f32, BORDER_MUTED))).clicked() {
                    self.activity_filter = sev;
                }
            }
        });
        ui.add_space(6.0);
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().show(ui, |ui| {
                let snapshot = self.ids_events.lock().map(|l| l.clone()).unwrap_or_default();
                let mut shown = 0usize;
                for ev in snapshot {
                    if let Some(f) = self.activity_filter {
                        if ev.severity != f { continue; }
                    }
                    shown += 1;
                    let col = match ev.severity {
                        AlertSeverity::Critical | AlertSeverity::High => RED,
                        AlertSeverity::Medium => YELLOW,
                        _ => GREEN,
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(ev.at.format("%H:%M:%S").to_string()).monospace().size(11.0).color(TEXT_MUTED));
                        ui.label(RichText::new(format!("[{:?}]", ev.severity)).monospace().strong().size(11.0).color(col));
                        ui.label(RichText::new(format!("[{}]", ev.source)).monospace().strong().size(11.0).color(YELLOW));
                        ui.label(RichText::new(&ev.message).size(12.0).color(TEXT_PRIMARY));
                    });
                }
                if shown == 0 {
                    ui.label(RichText::new("No matching events recorded.").color(TEXT_MUTED));
                }
            });
        });
    }

    fn render_quarantine(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("AES-256-GCM Quarantine Vault & Startup Monitor").size(20.0).strong().color(TEXT_PRIMARY));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(!self.loading_vault, primary_button(if self.loading_vault { "REFRESHING..." } else { "REFRESH" })).clicked() {
                    self.refresh_vault_and_persistence();
                }
                if self.loading_vault { ui.spinner(); }
            });
        });
        ui.add_space(8.0);
        ui.label(RichText::new(format!("Quarantined Files ({})", self.quarantine.len())).size(15.0).strong().color(TEXT_PRIMARY));

        let mut restore_id: Option<String> = None;
        let mut shred_target: Option<(String, String)> = None;
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.quarantine.is_empty() {
                ui.label(RichText::new("Quarantine vault is empty.").color(TEXT_MUTED));
            } else {
                for r in &self.quarantine {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(r.original_path.display().to_string()).monospace().strong().color(YELLOW));
                            ui.label(RichText::new(format!("{} • {}", r.reason, format_bytes(r.size_bytes))).monospace().size(11.0).color(TEXT_MUTED));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(danger_button("SHRED")).clicked() {
                                shred_target = Some((r.id.clone(), r.original_path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string()));
                            }
                            if ui.add(success_button("RESTORE")).clicked() { restore_id = Some(r.id.clone()); }
                        });
                    });
                    ui.separator();
                }
            }
        });
        if let Some(id) = restore_id {
            match QuarantineVault::open(self.paths.quarantine_dir.clone()).and_then(|v| v.restore(&id, None)) {
                Ok(dest) => { self.notify(format!("Restored to {}", dest.display()), GREEN); self.refresh_vault_and_persistence(); }
                Err(e) => self.notify(format!("Restore failed: {e}"), RED),
            }
        }
        if let Some((id, original_name)) = shred_target {
            self.pending_confirm = Some(PendingConfirm::ShredQuarantine { id, original_name });
        }

        ui.add_space(10.0);
        ui.label(RichText::new(format!("Startup & Persistence Snapshot ({})", self.persistence.len())).size(15.0).strong().color(TEXT_PRIMARY));
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                if self.persistence.is_empty() {
                    ui.label(RichText::new("No persistence items found.").color(TEXT_MUTED));
                } else {
                    for item in &self.persistence {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("[{}]", item.source)).monospace().size(11.0).color(TEXT_MUTED));
                            ui.label(RichText::new(&item.name).monospace().strong().size(12.0).color(if item.suspicious { YELLOW } else { TEXT_PRIMARY }));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(RichText::new(format!("{:?}", item.severity)).monospace().size(11.0).color(if item.suspicious { YELLOW } else { GREEN }));
                            });
                        });
                    }
                }
            });
        });
    }

    fn render_cleaner(&mut self, ui: &mut egui::Ui) {
        let selected_total: u64 = self.cleaner_cats.iter().filter(|c| self.selected_cats.contains(&c.id)).map(|c| c.reclaimable_bytes).sum();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("System & Cache Cleaner").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(RichText::new("Dry-run first — removes only temp files, crash dumps & browser caches (keeps passwords/logins)").size(12.0).color(TEXT_MUTED));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(!self.selected_cats.is_empty(), success_button(&format!("CLEAN ({})", format_bytes(selected_total)))).clicked() {
                    let ids: Vec<String> = self.selected_cats.iter().cloned().collect();
                    self.pending_confirm = Some(PendingConfirm::CleanCategories { ids, bytes: selected_total });
                }
                if ui.add_enabled(!self.selected_cats.is_empty(), primary_button("DRY RUN")).clicked() {
                    let ids: Vec<String> = self.selected_cats.iter().cloned().collect();
                    let res = clean_selected_categories(&ids, true);
                    self.notify(format!("Dry-run: {} files ({}) reclaimable.", res.removed_files, format_bytes(res.reclaimed_bytes)), YELLOW);
                    self.last_clean_result = Some(res);
                }
                if ui.add_enabled(!self.analyzing_cleaner, egui::Button::new("ANALYZE")).clicked() {
                    self.analyze_cleaner_async();
                }
            });
        });
        ui.add_space(10.0);
        if self.analyzing_cleaner {
            ui.horizontal(|ui| { ui.spinner(); ui.label(RichText::new("Measuring reclaimable disk space...").color(YELLOW)); });
        }
        ScrollArea::vertical().show(ui, |ui| {
            for c in &self.cleaner_cats {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let mut checked = self.selected_cats.contains(&c.id);
                        if ui.checkbox(&mut checked, "").changed() {
                            if checked { self.selected_cats.insert(c.id.clone()); } else { self.selected_cats.remove(&c.id); }
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&c.label).strong().color(TEXT_PRIMARY));
                            ui.label(RichText::new(&c.description).size(11.5).color(TEXT_MUTED));
                            ui.label(RichText::new(format!("{} files", c.file_count)).monospace().size(11.0).color(TEXT_MUTED));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new(format_bytes(c.reclaimable_bytes)).monospace().strong().size(14.0).color(YELLOW));
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });
        if let Some(res) = &self.last_clean_result {
            ui.add_space(6.0);
            accent_card_frame(GREEN).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(format!("{}: {} files • {} • skipped in-use: {}", if res.dry_run { "DRY RUN" } else { "CLEANED" }, res.removed_files, format_bytes(res.reclaimed_bytes), res.skipped_in_use)).monospace().strong().color(GREEN));
            });
        }
    }

    fn render_settings_ai(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical().show(ui, |ui| {
            ui.label(RichText::new("Settings & Gemini AI Assistant").size(20.0).strong().color(TEXT_PRIMARY));
            ui.add_space(8.0);

            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Startup & Behavior").strong().color(YELLOW));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let mut auto = self.autostart_active;
                    if ui.checkbox(&mut auto, "Start automatically when PC turns on (minimized to tray)").changed() {
                        if auto {
                            if let Ok(exe) = std::env::current_exe() {
                                match enable_autostart(&exe) {
                                    Ok(()) => { self.autostart_active = true; self.config.start_on_boot = true; self.persist_config(); self.notify("Autostart enabled.", GREEN); }
                                    Err(e) => self.notify(format!("Autostart failed: {e}"), RED),
                                }
                            }
                        } else {
                            let _ = disable_autostart();
                            self.autostart_active = false;
                            self.config.start_on_boot = false;
                            self.persist_config();
                            self.notify("Autostart disabled.", YELLOW);
                        }
                    }
                });
                if ui.checkbox(&mut self.config.gaming_silent_mode, "Gaming / Silent Mode (suppress non-critical toasts)").changed() {
                    self.persist_config();
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Pop-up Sensitivity:").color(TEXT_MUTED));
                    for mode in ["paranoid", "balanced", "silent"] {
                        let sel = self.config.alert_sensitivity == mode;
                        if ui.add(egui::Button::new(RichText::new(mode.to_uppercase()).color(if sel { BLACK } else { TEXT_PRIMARY })).fill(if sel { YELLOW } else { PANEL_BG })).clicked() {
                            self.config.alert_sensitivity = mode.to_string();
                            self.persist_config();
                        }
                    }
                });
            });

            ui.add_space(6.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Trusted Apps & Blocked Apps").strong().color(YELLOW));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.trusted_input).hint_text("Add trusted app name (e.g. code.exe)...").desired_width(260.0));
                    if ui.button("TRUST APP").clicked() && !self.trusted_input.trim().is_empty() {
                        let v = self.trusted_input.trim().to_string();
                        self.trusted_input.clear();
                        if !self.config.trusted_apps.contains(&v) {
                            self.config.trusted_apps.push(v);
                            self.persist_config();
                        }
                    }
                });
                if !self.config.trusted_apps.is_empty() {
                    ui.label(RichText::new(format!("Trusted: {}", self.config.trusted_apps.join(", "))).monospace().size(11.0).color(GREEN));
                }
                if !self.config.blocked_apps.is_empty() {
                    let mut unblock: Option<String> = None;
                    for b in &self.config.blocked_apps {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("Blocked: {b}")).monospace().size(11.0).color(RED));
                            if ui.button("Unblock").clicked() { unblock = Some(b.clone()); }
                        });
                    }
                    if let Some(exe) = unblock {
                        let _ = unblock_app_outbound(&exe);
                        self.config.blocked_apps.retain(|x| x != &exe);
                        self.persist_config();
                    }
                }
            });

            ui.add_space(10.0);
            ui.label(RichText::new("AI Security Assistant (Gemini)").size(17.0).strong().color(TEXT_PRIMARY));
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("API KEY:").monospace().size(11.5).color(TEXT_MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.config.gemini_api_key).password(true).desired_width(230.0).hint_text("Paste Gemini key or GEMINI_API_KEY"));
                    ui.label(RichText::new("MODEL:").monospace().size(11.5).color(TEXT_MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.config.gemini_model).desired_width(150.0));
                    if ui.add(primary_button("SAVE KEY")).clicked() {
                        self.persist_config();
                        self.notify("Gemini settings saved to config.json.", GREEN);
                    }
                });
            });

            if let Some(notice) = &self.offline_notice {
                ui.add_space(4.0);
                threat_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("OFFLINE: {notice}")).strong().size(12.0).color(RED));
                });
            }

            ui.add_space(6.0);
            for m in &self.chat {
                let frame = if m.is_user { accent_card_frame(YELLOW) } else { card_frame() };
                frame.show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(if m.is_user { "YOU" } else { "AEGIS GEMINI ASSISTANT" }).monospace().strong().size(10.5).color(if m.is_user { YELLOW } else { GREEN }));
                    ui.add_space(4.0);
                    ui.label(RichText::new(&m.text).size(12.5).color(TEXT_PRIMARY));
                });
                ui.add_space(4.0);
            }
            if self.gemini_busy {
                card_frame().show(ui, |ui| { ui.horizontal(|ui| { ui.spinner(); ui.label(RichText::new("Asking Gemini...").color(YELLOW)); }); });
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let resp = ui.add(egui::TextEdit::singleline(&mut self.chat_input).desired_width((ui.available_width() - 120.0).max(160.0)).hint_text("Ask Gemini about port 4444, startup items, LOLBins...").font(egui::FontId::monospace(12.0)));
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.add_enabled(!self.gemini_busy, primary_button(if self.gemini_busy { "WAIT..." } else { "SEND" })).clicked() || enter) && !self.chat_input.trim().is_empty() {
                    let q = self.chat_input.trim().to_string();
                    self.chat_input.clear();
                    self.send_to_gemini(q);
                }
            });
        });
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Intercept window X -> hide to system tray (unless user chose Quit in tray menu).
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_exit && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        self.handle_keyboard_shortcuts(ctx);
        self.poll_background(ctx);
        self.render_sidebar(ctx);
        self.render_confirm_modal(ctx);
        self.render_popup_modal(ctx);

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_DARK).inner_margin(Margin::symmetric(18, 18)))
            .show(ctx, |ui| {
                if let Some((msg, color, _)) = self.toast.clone() {
                    accent_card_frame(color).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&msg).strong().color(color));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("✕").clicked() { self.toast = None; }
                            });
                        });
                    });
                    ui.add_space(8.0);
                }

                match self.tab {
                    Tab::Overview => self.render_overview(ui),
                    Tab::Scanner => self.render_scanner(ui),
                    Tab::Shields => self.render_shields(ui),
                    Tab::NetworkGuard => self.render_network_guard(ui),
                    Tab::Activity => self.render_activity(ui),
                    Tab::Quarantine => self.render_quarantine(ui),
                    Tab::Cleaner => self.render_cleaner(ui),
                    Tab::SettingsAi => self.render_settings_ai(ui),
                }
            });

        let busy = self.scanning || self.analyzing_cleaner || self.loading_ports || self.loading_vault || self.gemini_busy || self.active_popup.is_some();
        ctx.request_repaint_after(Duration::from_secs(if busy { 0 } else { 2 }));
    }
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: &str, value_color: Color32) {
    card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(label).monospace().size(10.5).color(TEXT_MUTED));
        ui.add_space(2.0);
        ui.label(RichText::new(value).monospace().strong().size(20.0).color(value_color));
    });
}

fn shield_toggle_card(ui: &mut egui::Ui, title: &str, desc: &str, value: &mut bool) -> bool {
    let mut changed = false;
    card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let text_w = (ui.available_width() - 78.0).max(120.0);
            ui.allocate_ui_with_layout(Vec2::new(text_w, 0.0), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                ui.add(egui::Label::new(RichText::new(title).strong().color(TEXT_PRIMARY)).wrap());
                ui.add(egui::Label::new(RichText::new(desc).size(11.5).color(TEXT_MUTED)).wrap());
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lbl = if *value { "ON" } else { "OFF" };
                let fill = if *value { GREEN } else { BORDER_MUTED };
                let fg = if *value { BLACK } else { TEXT_PRIMARY };
                if ui.add(egui::Button::new(RichText::new(lbl).monospace().strong().color(fg)).fill(fill).stroke(Stroke::new(2.0_f32, BLACK)).corner_radius(CornerRadius::same(2))).clicked() {
                    *value = !*value;
                    changed = true;
                }
            });
        });
    });
    ui.add_space(4.0);
    changed
}

fn current_rss_mb() -> f64 {
    let Ok(pid) = get_current_pid() else { return 0.0; };
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[Pid::from_u32(pid.as_u32())]), true, ProcessRefreshKind::nothing().with_memory());
    sys.process(pid).map(|p| p.memory() as f64 / (1024.0 * 1024.0)).unwrap_or(0.0)
}

fn parse_cli_flags() -> (bool, Option<Tab>) {
    let args: Vec<String> = std::env::args().collect();
    let minimized = args.iter().any(|a| a == "--minimized");
    let mut start_tab = None;
    for i in 0..args.len() {
        if args[i] == "--start-tab" {
            if let Some(val) = args.get(i + 1) {
                start_tab = match val.to_ascii_lowercase().as_str() {
                    "overview" => Some(Tab::Overview),
                    "scanner" => Some(Tab::Scanner),
                    "shields" => Some(Tab::Shields),
                    "ports" | "network" => Some(Tab::NetworkGuard),
                    "activity" | "alerts" => Some(Tab::Activity),
                    "vault" | "quarantine" => Some(Tab::Quarantine),
                    "cleaner" => Some(Tab::Cleaner),
                    "assistant" | "settings" => Some(Tab::SettingsAi),
                    _ => None,
                };
            }
        }
    }
    (minimized, start_tab)
}

fn notify_existing_instance() -> bool {
    if let Ok(mut stream) = TcpStream::connect(SINGLE_INSTANCE_ADDR) {
        let _ = stream.write_all(b"WAKE");
        return true;
    }
    false
}

fn main() -> eframe::Result<()> {
    let (minimized, start_tab) = parse_cli_flags();
    // Single-instance check (skip wake redirect when taking scripted --start-tab screenshots).
    if start_tab.is_none() && notify_existing_instance() {
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AegisRust — Real-Time Security Suite")
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([940.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native(
        "AegisRust",
        options,
        Box::new(move |cc| Ok(Box::new(AegisApp::new(cc, minimized, start_tab)))),
    )
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod gemini;
mod theme;

use aegis_cleaner::{
    analyze_categories, clean_selected_categories, default_categories, CleanResult,
};
use aegis_core::{
    AegisConfig, AegisPaths, AlertSeverity, CleanerCategorySummary, PersistenceEntry, PortEntry,
    QuarantineRecord, ScanFinding, ScanReport,
};
use aegis_edr::detect_suspicious_process_trees;
use aegis_netguard::{
    detect_sniffers, kill_process, list_persistence_entries, list_ports_and_alerts,
};
use aegis_quarantine::QuarantineVault;
use aegis_realtime::{RealtimeConfig, RealtimeGuard};
use aegis_signatures::ScanEngine;
use chrono::{DateTime, Local};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, ScrollArea, Stroke, Vec2};
use gemini::{ask_gemini, GeminiReply, GeminiTurn};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{get_current_pid, Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use theme::*;

const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Scanner,
    PortGuard,
    Cleaner,
    VaultStartup,
    Assistant,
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

enum BgMessage {
    ScanDone(ScanReport),
    CleanerDone(Vec<CleanerCategorySummary>),
    PortsDone(Vec<PortEntry>),
    VaultPersistenceDone(Vec<QuarantineRecord>, Vec<PersistenceEntry>),
    GeminiDone(GeminiReply),
    IdsAlert(IdsEvent),
}

#[derive(Clone)]
enum PendingConfirm {
    KillPid { pid: u32, process: String },
    ShredQuarantine { id: String, original_name: String },
    CleanCategories { ids: Vec<String>, bytes: u64 },
}

struct AegisApp {
    tab: Tab,
    paths: AegisPaths,
    config_path: PathBuf,
    engine: Arc<ScanEngine>,
    bg_rx: Receiver<BgMessage>,
    bg_tx: Sender<BgMessage>,
    _rt_runtime: Option<tokio::runtime::Runtime>,
    ids_events: Arc<Mutex<Vec<IdsEvent>>>,
    realtime_flag: Arc<AtomicBool>,
    pending_confirm: Option<PendingConfirm>,

    // Shield toggles & telemetry
    realtime_guard: bool,
    ransomware_shield: bool,
    netguard_active: bool,
    webcam_alert: bool,
    rss_mb: f64,
    last_rss_poll: Instant,
    last_ids_poll: Instant,
    toast: Option<(String, Color32, Instant)>,

    // Scanner state
    scan_path_input: String,
    scanning: bool,
    last_report: Option<ScanReport>,
    findings: Vec<ScanFinding>,

    // Port Guard state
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
    gemini_api_key: String,
    gemini_model: String,
    gemini_busy: bool,
    offline_notice: Option<String>,
}

impl AegisApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_neo_brutalist_theme(&cc.egui_ctx);

        let paths = AegisPaths::discover();
        let _ = paths.ensure_dirs();
        let config_path = paths.data_dir.join("config.json");
        let saved_cfg = AegisConfig::load_or_default(&config_path);
        let realtime_flag = Arc::new(AtomicBool::new(saved_cfg.realtime_guard));
        let engine = Arc::new(
            ScanEngine::from_hash_db_path(&paths.hash_db_path)
                .unwrap_or_else(|_| ScanEngine::default()),
        );

        let (bg_tx, bg_rx) = channel::<BgMessage>();
        let ids_events = Arc::new(Mutex::new(vec![IdsEvent {
            at: Local::now(),
            severity: AlertSeverity::Info,
            source: "IDS Engine".to_string(),
            message: format!(
                "Realtime protection initialized ({} signatures loaded).",
                engine.signature_count()
            ),
        }]));

        // Start lightweight background Tokio runtime solely for OS-native ~/Downloads watcher.
        let rt_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .ok();

        if let Some(rt) = &rt_runtime {
            let eng = Arc::clone(&engine);
            let tx = bg_tx.clone();
            let rt_flag = Arc::clone(&realtime_flag);
            let dl_label = paths
                .downloads_dir
                .as_ref()
                .map(|d| d.display().to_string())
                .unwrap_or_else(|| "default watch folder".to_string());
            let _ = tx.send(BgMessage::IdsAlert(IdsEvent {
                at: Local::now(),
                severity: AlertSeverity::Info,
                source: "Download Guard".to_string(),
                message: format!("Watching {dl_label} in real time."),
            }));
            rt.spawn(async move {
                let mut cfg = RealtimeConfig::default();
                cfg.send_toasts = true;
                if let Ok(mut guard) = RealtimeGuard::start(cfg, eng) {
                    while let Some(finding) = guard.findings_rx.recv().await {
                        if !rt_flag.load(Ordering::Relaxed) {
                            continue;
                        }
                        let _ = tx.send(BgMessage::IdsAlert(IdsEvent {
                            at: Local::now(),
                            severity: finding.severity,
                            source: "Download Guard".to_string(),
                            message: format!(
                                "Flagged {} (entropy {:.2}, rules: {:?})",
                                finding.path.display(),
                                finding.entropy,
                                finding.matched_rules
                            ),
                        }));
                    }
                }
            });
        }

        let default_scan = paths
            .downloads_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| std::env::temp_dir().display().to_string());

        let mut app = Self {
            tab: Tab::Overview,
            paths,
            config_path,
            engine,
            bg_rx,
            bg_tx,
            _rt_runtime: rt_runtime,
            ids_events,
            realtime_flag,
            pending_confirm: None,
            realtime_guard: saved_cfg.realtime_guard,
            ransomware_shield: saved_cfg.ransomware_shield,
            netguard_active: saved_cfg.netguard_active,
            webcam_alert: saved_cfg.webcam_alert,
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
                text: "I am the AegisRust AI Security Assistant powered by Google Gemini. Enter your Gemini API key above (or set GEMINI_API_KEY) for live multi-turn security chat with your real system context. No internet? I will let you know immediately, and the quick buttons above still run offline using your live local data.".to_string(),
            }],
            chat_input: String::new(),
            gemini_api_key: saved_cfg.gemini_api_key,
            gemini_model: saved_cfg.gemini_model,
            gemini_busy: false,
            offline_notice: None,
        };

        if let Some(start_tab) = parse_start_tab() {
            app.tab = start_tab;
        }

        // Kick off initial live data loads on background threads so startup & every tab stay instant.
        app.refresh_ports_async();
        app.analyze_cleaner_async();
        app.refresh_vault_and_persistence();
        app
    }

    fn persist_config(&self) {
        self.realtime_flag
            .store(self.realtime_guard, Ordering::Relaxed);
        let cfg = AegisConfig {
            realtime_guard: self.realtime_guard,
            ransomware_shield: self.ransomware_shield,
            netguard_active: self.netguard_active,
            webcam_alert: self.webcam_alert,
            gemini_api_key: self.gemini_api_key.clone(),
            gemini_model: self.gemini_model.clone(),
        };
        let _ = cfg.save(&self.config_path);
    }

    fn effective_gemini_key(&self) -> String {
        let trimmed = self.gemini_api_key.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
        std::env::var("GEMINI_API_KEY").unwrap_or_default()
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
            let reply = self.answer_assistant(
                self.chat
                    .last()
                    .map(|m| m.text.as_str())
                    .unwrap_or(""),
            );
            self.chat.push(ChatMessage {
                is_user: false,
                text: format!(
                    "[Local offline mode — add a Gemini API key above for full conversational AI]\n\n{reply}"
                ),
            });
            return;
        }

        self.gemini_busy = true;
        let model = self.gemini_model.clone();
        let ctx = self.build_system_context();
        let history: Vec<GeminiTurn> = self
            .chat
            .iter()
            .skip(1) // skip intro blurb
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

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_confirm.clone() else {
            return;
        };
        let (title, detail, confirm_label) = match &action {
            PendingConfirm::KillPid { pid, process } => (
                "Confirm Process Termination",
                format!("Force-terminate PID {pid} ({process})? Unsaved work in that process will be lost."),
                "KILL PID",
            ),
            PendingConfirm::ShredQuarantine { original_name, .. } => (
                "Confirm Permanent Shred",
                format!("Permanently overwrite and delete quarantined item '{original_name}'? This cannot be undone."),
                "SHRED PERMANENTLY",
            ),
            PendingConfirm::CleanCategories { ids, bytes } => (
                "Confirm System Clean",
                format!("Delete files across {} selected category(s) (~{} reclaimable)? Logins and passwords are not touched.", ids.len(), format_bytes(*bytes)),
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
                ui.label(RichText::new(detail).size(12.5));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(danger_button(confirm_label)).clicked() {
                        confirmed = true;
                    }
                    if ui.button("CANCEL").clicked() {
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

    fn notify(&mut self, msg: impl Into<String>, color: Color32) {
        self.toast = Some((msg.into(), color, Instant::now()));
    }

    fn push_ids_event(&self, ev: IdsEvent) {
        if let Ok(mut list) = self.ids_events.lock() {
            list.insert(0, ev);
            list.truncate(100);
        }
    }

    fn poll_background(&mut self) {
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
                            source: "Port Guard IDS".to_string(),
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
            }
        }

        if self.last_rss_poll.elapsed() >= Duration::from_secs(2) {
            self.rss_mb = current_rss_mb();
            self.last_rss_poll = Instant::now();
        }

        // Periodic lightweight IDS check for packet capture tools & suspicious parent->child process trees.
        if self.netguard_active && self.last_ids_poll.elapsed() >= Duration::from_secs(8) {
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
                for ev in detect_suspicious_process_trees() {
                    let _ = tx.send(BgMessage::IdsAlert(IdsEvent {
                        at: Local::now(),
                        severity: ev.severity,
                        source: "EDR Process Tree".to_string(),
                        message: ev.detail,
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
        let susp_startup: Vec<&PersistenceEntry> =
            self.persistence.iter().filter(|p| p.suspicious).collect();

        if q.contains("summary") || q.contains("status") || q.contains("safe") || q.contains("risk") {
            let ids_count = self.ids_events.lock().map(|l| l.len()).unwrap_or(0);
            let reclaim: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
            return format!(
                "LIVE SECURITY SUMMARY\n• Memory footprint: {:.1} MB RSS (ultra-low RAM)\n• Active sockets inspected: {} ({} suspicious)\n• Flagged scan findings: {}\n• Quarantine vault items: {}\n• Startup items checked: {} ({} script-based)\n• IDS events logged: {}\n• Reclaimable temp/cache junk: {}\n\nRecommendation: {}",
                self.rss_mb,
                self.ports.len(),
                susp_ports.len(),
                self.findings.len(),
                self.quarantine.len(),
                self.persistence.len(),
                susp_startup.len(),
                ids_count,
                format_bytes(reclaim),
                if susp_ports.is_empty() && self.findings.is_empty() {
                    "System looks clean right now. Keep Realtime Download Guard enabled and clean temp junk when ready."
                } else {
                    "Review flagged items in Live Scanner / Port Guard immediately and quarantine unknown executables or terminate suspicious PIDs."
                }
            );
        }

        if q.contains("4444") || q.contains("5555") || q.contains("reverse") || q.contains("shell") || q.contains("port") {
            if !susp_ports.is_empty() {
                let list = susp_ports
                    .iter()
                    .take(5)
                    .map(|p| {
                        format!(
                            "  - {}:{} (PID {:?}, {:?}): {}",
                            p.local_addr,
                            p.local_port,
                            p.pid,
                            p.process_name,
                            p.suspicious_reasons.join(", ")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                return format!(
                    "Found {} suspicious socket(s) right now:\n{list}\n\nNext step: Open Port Guard, verify the owning process path, and click KILL PID if unrecognized.",
                    susp_ports.len()
                );
            }
            return "No suspicious reverse-shell or C2 ports are active right now. Ports like 4444, 5555, 6667, 8443, and 31337 are monitored automatically—if a scripting engine (PowerShell, bash, cmd) connects out to one, Port Guard flags it red.".to_string();
        }

        if q.contains("entropy") || q.contains("pack") || q.contains("ransom") {
            return "Shannon entropy above 7.2 / 8.0 bits/byte means data is heavily compressed or encrypted—common in packed malware, crypters, and ransomware payloads. Legitimate installers can also score high, so check matched rules and file origin before quarantining.".to_string();
        }

        if q.contains("startup") || q.contains("persist") {
            if self.persistence.is_empty() {
                return "No user startup persistence entries were found in your standard startup directory.".to_string();
            }
            let names = self
                .persistence
                .iter()
                .map(|p| {
                    format!(
                        "  - [{}] {} ({})",
                        p.source,
                        p.name,
                        if p.suspicious { "CHECK" } else { "OK" }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            return format!(
                "Current startup items:\n{names}\n\nScript files (.ps1, .vbs, .bat, .hta) are highlighted because attackers commonly abuse them for persistence."
            );
        }

        if q.contains("clean") || q.contains("disk") || q.contains("junk") || q.contains("temp") {
            let total: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
            return format!(
                "System Cleaner found {} of reclaimable temp files, crash dumps, and browser caches (logins and passwords are never touched). Open System Cleaner to run a safe dry-run or clean selected categories.",
                format_bytes(total)
            );
        }

        if q.contains("lolbin") || q.contains("powershell") || q.contains("certutil") {
            return "LOLBins (Living-off-the-Land Binaries) are legitimate OS tools abused by attackers—such as `powershell -enc`, `certutil -urlcache`, `mshta http://`, or `curl | sh`. AegisRust checks both file contents and live process command lines for these patterns.".to_string();
        }

        format!(
            "Checked your live system context ({} sockets, {} findings, {} quarantine items, {} startup items). Try asking: \"give me a live security summary\", \"check suspicious ports\", \"explain startup items\", \"how much junk can I clean?\", or \"what is high entropy?\"",
            self.ports.len(),
            self.findings.len(),
            self.quarantine.len(),
            self.persistence.len()
        )
    }

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(220.0)
            .frame(
                egui::Frame::new()
                    .fill(SIDEBAR_BG)
                    .stroke(Stroke::new(2.0_f32, BORDER_MUTED))
                    .inner_margin(Margin::same(14)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(rect.translate(Vec2::new(2.0, 2.0)), CornerRadius::same(2), BLACK);
                    ui.painter().rect(
                        rect,
                        CornerRadius::same(2),
                        YELLOW,
                        Stroke::new(2.0_f32, BLACK),
                        egui::StrokeKind::Inside,
                    );
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "A",
                        egui::FontId::proportional(20.0),
                        BLACK,
                    );
                    ui.vertical(|ui| {
                        ui.label(RichText::new("AegisRust").size(17.0).strong().color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new(format!(
                                "v{} • {}",
                                env!("CARGO_PKG_VERSION"),
                                std::env::consts::OS
                            ))
                            .monospace()
                            .size(10.5)
                            .color(GREEN),
                        );
                    });
                });

                ui.add_space(16.0);

                let nav = [
                    (Tab::Overview, "Overview & IDS"),
                    (Tab::Scanner, "Live Scanner"),
                    (Tab::PortGuard, "Port Guard"),
                    (Tab::Cleaner, "System Cleaner"),
                    (Tab::VaultStartup, "Vault & Startup"),
                    (Tab::Assistant, "AI Assistant"),
                ];

                for (id, label) in nav {
                    let active = self.tab == id;
                    let fill = if active { YELLOW } else { PANEL_BG };
                    let fg = if active { BLACK } else { TEXT_PRIMARY };
                    let btn = egui::Button::new(RichText::new(label).color(fg).strong().size(13.0))
                        .fill(fill)
                        .stroke(Stroke::new(2.0_f32, if active { BLACK } else { BORDER_MUTED }))
                        .corner_radius(CornerRadius::same(2))
                        .min_size(Vec2::new(ui.available_width(), 36.0));
                    if ui.add(btn).clicked() {
                        self.tab = id;
                        if id == Tab::PortGuard {
                            self.refresh_ports_async();
                        } else if id == Tab::VaultStartup {
                            self.refresh_vault_and_persistence();
                        }
                    }
                    ui.add_space(4.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("RAM RSS").monospace().size(11.0).color(TEXT_MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{:.1} MB", self.rss_mb))
                                        .monospace()
                                        .strong()
                                        .size(11.5)
                                        .color(GREEN),
                                );
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("SOCKETS").monospace().size(11.0).color(TEXT_MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(self.ports.len().to_string())
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("SIGNATURES").monospace().size(11.0).color(TEXT_MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(self.engine.signature_count().to_string())
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        });
                    });
                });
            });
    }

    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let active_threats = self.findings.len()
            + self
                .ports
                .iter()
                .filter(|p| !p.suspicious_reasons.is_empty())
                .count();
        let banner_color = if active_threats == 0 { GREEN } else { RED };

        accent_card_frame(banner_color).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(if active_threats == 0 {
                            "● PROTECTED"
                        } else {
                            "▲ ATTENTION REQUIRED"
                        })
                        .monospace()
                        .strong()
                        .size(12.0)
                        .color(banner_color),
                    );
                    ui.label(
                        RichText::new("Realtime Intrusion Detection & Active Shield")
                            .size(22.0)
                            .strong(),
                    );
                    ui.label(
                        RichText::new("Native Rust desktop engine • Zero Electron • Zero WebView • Streaming 64 KiB SHA-256")
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(primary_button("QUICK SCAN DOWNLOADS")).clicked() {
                        self.tab = Tab::Scanner;
                        if let Some(dl) = self.paths.downloads_dir.clone() {
                            self.start_scan(dl);
                        }
                    }
                });
            });
        });

        ui.add_space(10.0);

        // Quick telemetry KPI row
        let reclaim: u64 = self.cleaner_cats.iter().map(|c| c.reclaimable_bytes).sum();
        ui.columns(4, |cols| {
            metric_card(&mut cols[0], "RAM FOOTPRINT", &format!("{:.1} MB", self.rss_mb), GREEN);
            metric_card(&mut cols[1], "ACTIVE SOCKETS", &self.ports.len().to_string(), TEXT_PRIMARY);
            metric_card(
                &mut cols[2],
                "ACTIVE ALERTS",
                &active_threats.to_string(),
                if active_threats == 0 { GREEN } else { RED },
            );
            metric_card(&mut cols[3], "RECLAIMABLE JUNK", &format_bytes(reclaim), YELLOW);
        });

        ui.add_space(10.0);
        ui.label(RichText::new("Protection Modules").size(15.0).strong());

        let mut toggled = false;
        ui.columns(2, |cols| {
            toggled |= shield_toggle_card(
                &mut cols[0],
                "Real-Time Download Guard",
                "OS-native watcher on ~/Downloads (pauses/resumes live alerting & persisted)",
                &mut self.realtime_guard,
            );
            toggled |= shield_toggle_card(
                &mut cols[1],
                "Ransomware Entropy Shield",
                "Flags high Shannon entropy (> 7.2 bits/byte) on packed executables (persisted)",
                &mut self.ransomware_shield,
            );
        });
        ui.columns(2, |cols| {
            toggled |= shield_toggle_card(
                &mut cols[0],
                "Port & Sniffer IDS Guard",
                "Controls periodic sniffer/promiscuous-mode polling & socket alerts (persisted)",
                &mut self.netguard_active,
            );
            toggled |= shield_toggle_card(
                &mut cols[1],
                "Privacy & Persistence Watch",
                "Startup folder monitor (OS webcam/mic handle hook pending; persisted)",
                &mut self.webcam_alert,
            );
        });
        if toggled {
            self.persist_config();
            self.notify("Shield settings saved to config.json.", GREEN);
        }

        ui.add_space(10.0);
        ui.label(RichText::new("Live IDS Event Feed").size(15.0).strong());
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
                let snapshot = self
                    .ids_events
                    .lock()
                    .map(|l| l.clone())
                    .unwrap_or_default();
                for ev in snapshot {
                    let col = match ev.severity {
                        AlertSeverity::Critical | AlertSeverity::High => RED,
                        AlertSeverity::Medium => YELLOW,
                        _ => GREEN,
                    };
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(ev.at.format("%H:%M:%S").to_string())
                                .monospace()
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            RichText::new(format!("[{}]", ev.source))
                                .monospace()
                                .strong()
                                .size(11.0)
                                .color(col),
                        );
                        ui.label(RichText::new(&ev.message).size(12.0));
                    });
                }
            });
        });
    }

    fn render_scanner(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Live Downloads & On-Demand Scanner").size(20.0).strong());
        ui.label(
            RichText::new("Streaming SHA-256 + magic header parser + Shannon entropy + LOLBin/EICAR rules")
                .size(12.0)
                .color(TEXT_MUTED),
        );
        ui.add_space(8.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.scan_path_input)
                        .desired_width((ui.available_width() - 220.0).max(200.0))
                        .hint_text("Select or type a folder or file path...")
                        .font(egui::FontId::monospace(12.0)),
                );
                if ui.button("BROWSE...").clicked() {
                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        self.scan_path_input = folder.display().to_string();
                    }
                }
                if ui
                    .add_enabled(
                        !self.scanning && !self.scan_path_input.trim().is_empty(),
                        primary_button(if self.scanning { "SCANNING..." } else { "SCAN NOW" }),
                    )
                    .clicked()
                {
                    let target = PathBuf::from(self.scan_path_input.trim());
                    self.start_scan(target);
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if let Some(dl) = self.paths.downloads_dir.clone() {
                    if ui.add_enabled(!self.scanning, egui::Button::new("Scan Downloads")).clicked() {
                        self.start_scan(dl);
                    }
                }
                if let Some(desk) = dirs::desktop_dir() {
                    if ui.add_enabled(!self.scanning, egui::Button::new("Scan Desktop")).clicked() {
                        self.start_scan(desk);
                    }
                }
                if ui.add_enabled(!self.scanning, egui::Button::new("Scan Temp")).clicked() {
                    self.start_scan(std::env::temp_dir());
                }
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
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "LAST SCAN: {} files • {} • {} skipped • {} threat(s) • {} read error(s)",
                            report.scanned_files,
                            format_bytes(report.total_bytes),
                            report.skipped_files,
                            self.findings.len(),
                            report.errors.len()
                        ))
                        .monospace()
                        .size(12.0)
                        .color(if self.findings.is_empty() { GREEN } else { RED }),
                    );
                });
            });
        }

        ui.add_space(8.0);
        ui.label(
            RichText::new(format!("Flagged Findings ({})", self.findings.len()))
                .size(15.0)
                .strong(),
        );

        let mut to_quarantine: Option<usize> = None;
        ScrollArea::vertical().show(ui, |ui| {
            if self.findings.is_empty() {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("No threats detected. Click Scan Downloads / Desktop / Temp or browse to any path.")
                            .color(TEXT_MUTED),
                    );
                });
            }
            for (idx, f) in self.findings.iter().enumerate() {
                threat_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "[{:?}] {}",
                                    f.severity,
                                    f.path.display()
                                ))
                                .monospace()
                                .strong()
                                .color(RED),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "sha256={} | format={} | entropy={:.2}/8.00 | rules={}",
                                    f.short_hash(),
                                    f.binary_format,
                                    f.entropy,
                                    f.matched_rules.join(", ")
                                ))
                                .monospace()
                                .size(11.0)
                                .color(TEXT_MUTED),
                            );
                            for r in &f.reasons {
                                ui.label(RichText::new(format!("• {r}")).size(11.5));
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(danger_button("QUARANTINE")).clicked() {
                                to_quarantine = Some(idx);
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });

        if let Some(idx) = to_quarantine {
            self.quarantine_finding(idx);
        }
    }

    fn render_port_guard(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Port & Intrusion Guard").size(20.0).strong());
                ui.label(
                    RichText::new("Live TCP/UDP sockets mapped to owning PIDs, reverse-shell ports & LOLBin indicators")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !self.loading_ports,
                        primary_button(if self.loading_ports { "REFRESHING..." } else { "REFRESH SOCKETS" }),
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
                    .hint_text("Filter by process, port, IP, or PID...")
                    .desired_width(300.0)
                    .font(egui::FontId::monospace(12.0)),
            );
            ui.checkbox(&mut self.suspicious_only, "Suspicious only");
        });
        ui.add_space(6.0);

        let filter = self.port_filter.to_ascii_lowercase();
        let mut kill_target: Option<(u32, String)> = None;

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("ports_grid")
                    .striped(true)
                    .spacing(Vec2::new(14.0, 6.0))
                    .show(ui, |ui| {
                        for hdr in ["PROTO", "LOCAL", "REMOTE", "PID", "PROCESS", "STATE", "ACTION"] {
                            ui.label(RichText::new(hdr).monospace().strong().size(11.0).color(YELLOW));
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
                            let pid_str = p.pid.map(|x| x.to_string()).unwrap_or_else(|| "-".to_string());

                            if !filter.is_empty() {
                                let hay = format!("{local} {remote} {proc_name} {pid_str} {}", p.protocol)
                                    .to_ascii_lowercase();
                                if !hay.contains(&filter) {
                                    continue;
                                }
                            }

                            let col = if p.suspicious_reasons.is_empty() {
                                TEXT_PRIMARY
                            } else {
                                RED
                            };
                            ui.label(RichText::new(&p.protocol).monospace().size(11.5).color(col));
                            ui.label(RichText::new(local).monospace().size(11.5).color(col));
                            ui.label(RichText::new(remote).monospace().size(11.5).color(TEXT_MUTED));
                            ui.label(RichText::new(pid_str).monospace().size(11.5).color(col));
                            ui.label(RichText::new(proc_name).monospace().size(11.5).color(col));
                            ui.label(RichText::new(&p.state).monospace().size(11.0).color(TEXT_MUTED));
                            if let Some(pid) = p.pid {
                                if pid > 4 {
                                    if ui.add(danger_button("KILL PID")).clicked() {
                                        kill_target = Some((pid, proc_name.to_string()));
                                    }
                                } else {
                                    ui.label(RichText::new("SYSTEM").monospace().size(10.0).color(TEXT_MUTED));
                                }
                            } else {
                                ui.label("-");
                            }
                            ui.end_row();
                        }
                    });
            });
        });

        if let Some((pid, process)) = kill_target {
            self.pending_confirm = Some(PendingConfirm::KillPid { pid, process });
        }
    }

    fn render_cleaner(&mut self, ui: &mut egui::Ui) {
        let selected_total: u64 = self
            .cleaner_cats
            .iter()
            .filter(|c| self.selected_cats.contains(&c.id))
            .map(|c| c.reclaimable_bytes)
            .sum();

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("System & Cache Cleaner").size(20.0).strong());
                ui.label(
                    RichText::new("Dry-run first — removes only temp files, crash dumps & browser caches (keeps passwords/logins)")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !self.selected_cats.is_empty(),
                        success_button(&format!("CLEAN ({})", format_bytes(selected_total))),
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
                    .add_enabled(!self.selected_cats.is_empty(), primary_button("DRY RUN"))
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
                        YELLOW,
                    );
                    self.last_clean_result = Some(res);
                }
                if ui
                    .add_enabled(!self.analyzing_cleaner, egui::Button::new("ANALYZE"))
                    .clicked()
                {
                    self.analyze_cleaner_async();
                }
            });
        });

        ui.add_space(10.0);

        if self.analyzing_cleaner {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("Measuring reclaimable disk space...").color(YELLOW));
            });
        }

        for c in &self.cleaner_cats {
            card_frame().show(ui, |ui| {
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
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&c.label).strong());
                        ui.label(RichText::new(&c.description).size(11.5).color(TEXT_MUTED));
                        ui.label(
                            RichText::new(format!("{} files", c.file_count))
                                .monospace()
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format_bytes(c.reclaimable_bytes))
                                .monospace()
                                .strong()
                                .size(14.0)
                                .color(YELLOW),
                        );
                    });
                });
            });
            ui.add_space(4.0);
        }

        if let Some(res) = &self.last_clean_result {
            ui.add_space(6.0);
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
    }

    fn render_vault_startup(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("AES-256-GCM Quarantine Vault & Startup Monitor")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !self.loading_vault,
                        primary_button(if self.loading_vault { "REFRESHING..." } else { "REFRESH" }),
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
        ui.label(RichText::new(format!("Quarantined Files ({})", self.quarantine.len())).size(15.0).strong());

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
                            ui.label(
                                RichText::new(r.original_path.display().to_string())
                                    .monospace()
                                    .strong()
                                    .color(YELLOW),
                            );
                            ui.label(
                                RichText::new(format!("{} • {}", r.reason, format_bytes(r.size_bytes)))
                                    .monospace()
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(danger_button("SHRED")).clicked() {
                                shred_target = Some((
                                    r.id.clone(),
                                    r.original_path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("file")
                                        .to_string(),
                                ));
                            }
                            if ui.add(success_button("RESTORE")).clicked() {
                                restore_id = Some(r.id.clone());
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

        ui.add_space(10.0);
        ui.label(
            RichText::new(format!("Startup & Persistence Snapshot ({})", self.persistence.len()))
                .size(15.0)
                .strong(),
        );
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.persistence.is_empty() {
                ui.label(RichText::new("No persistence items found.").color(TEXT_MUTED));
            } else {
                for item in &self.persistence {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("[{}]", item.source))
                                .monospace()
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            RichText::new(&item.name)
                                .monospace()
                                .strong()
                                .size(12.0)
                                .color(if item.suspicious { YELLOW } else { TEXT_PRIMARY }),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{:?}", item.severity))
                                    .monospace()
                                    .size(11.0)
                                    .color(if item.suspicious { YELLOW } else { GREEN }),
                            );
                        });
                    });
                }
            }
        });
    }

    fn render_assistant(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("AI Security Assistant (Gemini)")
                .size(20.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.label(
            RichText::new("Multi-turn conversation powered by Google Gemini using your live sockets, IDS alerts, findings & startup snapshot")
                .size(12.0)
                .color(TEXT_MUTED),
        );
        ui.add_space(6.0);

        // Gemini configuration strip
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("API KEY:").monospace().size(11.5).color(TEXT_MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.gemini_api_key)
                        .password(true)
                        .desired_width(240.0)
                        .hint_text("Paste Gemini key (or set GEMINI_API_KEY)")
                        .font(egui::FontId::monospace(11.5)),
                );
                ui.label(RichText::new("MODEL:").monospace().size(11.5).color(TEXT_MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.gemini_model)
                        .desired_width(160.0)
                        .font(egui::FontId::monospace(11.5)),
                );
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
                ui.label(
                    RichText::new(format!("OFFLINE: {notice}"))
                        .strong()
                        .size(12.0)
                        .color(RED),
                );
            });
        }

        ui.add_space(6.0);

        ui.horizontal(|ui| {
            for prompt in [
                "Give me a live security summary",
                "Check suspicious ports",
                "Explain startup items",
                "How much junk can I clean?",
            ] {
                if ui.add_enabled(!self.gemini_busy, egui::Button::new(prompt)).clicked() {
                    let reply = self.answer_assistant(prompt);
                    self.chat.push(ChatMessage {
                        is_user: true,
                        text: prompt.to_string(),
                    });
                    self.chat.push(ChatMessage {
                        is_user: false,
                        text: reply,
                    });
                }
            }
        });

        ui.add_space(8.0);

        let input_height = 68.0;
        ScrollArea::vertical()
            .max_height((ui.available_height() - input_height).max(160.0))
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for m in &self.chat {
                    let frame = if m.is_user {
                        accent_card_frame(YELLOW)
                    } else {
                        card_frame()
                    };
                    frame.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(if m.is_user { "YOU" } else { "AEGIS GEMINI ASSISTANT" })
                                .monospace()
                                .strong()
                                .size(10.5)
                                .color(if m.is_user { YELLOW } else { GREEN }),
                        );
                        ui.add_space(4.0);
                        ui.label(RichText::new(&m.text).size(12.5).color(TEXT_PRIMARY));
                    });
                    ui.add_space(6.0);
                }
                if self.gemini_busy {
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(RichText::new("Asking Gemini...").color(YELLOW));
                        });
                    });
                }
            });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.chat_input)
                    .desired_width((ui.available_width() - 120.0).max(160.0))
                    .hint_text("Ask Gemini about port 4444, high entropy, LOLBins, startup items...")
                    .font(egui::FontId::monospace(12.0)),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui
                .add_enabled(
                    !self.gemini_busy,
                    primary_button(if self.gemini_busy { "WAIT..." } else { "SEND" }),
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
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background();
        self.render_sidebar(ctx);
        self.render_confirm_modal(ctx);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_DARK)
                    .inner_margin(Margin::same(18)),
            )
            .show(ctx, |ui| {
                if let Some((msg, color, _)) = self.toast.clone() {
                    accent_card_frame(color).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&msg).strong().color(color));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("✕").clicked() {
                                    self.toast = None;
                                }
                            });
                        });
                    });
                    ui.add_space(8.0);
                }

                match self.tab {
                    Tab::Overview => self.render_overview(ui),
                    Tab::Scanner => self.render_scanner(ui),
                    Tab::PortGuard => self.render_port_guard(ui),
                    Tab::Cleaner => self.render_cleaner(ui),
                    Tab::VaultStartup => self.render_vault_startup(ui),
                    Tab::Assistant => self.render_assistant(ui),
                }
            });

        // Low-CPU idle repaint interval (2s) so RAM & CPU stay tiny on 4 GB laptops.
        let busy = self.scanning
            || self.analyzing_cleaner
            || self.loading_ports
            || self.loading_vault
            || self.gemini_busy;
        ctx.request_repaint_after(Duration::from_secs(if busy { 0 } else { 2 }));
    }
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: &str, value_color: Color32) {
    card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(label).monospace().size(10.5).color(TEXT_MUTED));
        ui.label(RichText::new(value).monospace().strong().size(20.0).color(value_color));
    });
}

fn shield_toggle_card(ui: &mut egui::Ui, title: &str, desc: &str, value: &mut bool) -> bool {
    let mut changed = false;
    card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(title).strong());
                ui.label(RichText::new(desc).size(11.0).color(TEXT_MUTED));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lbl = if *value { "ON" } else { "OFF" };
                let fill = if *value { GREEN } else { BORDER_MUTED };
                let fg = if *value { BLACK } else { TEXT_PRIMARY };
                if ui
                    .add(
                        egui::Button::new(RichText::new(lbl).monospace().strong().color(fg))
                            .fill(fill)
                            .stroke(Stroke::new(2.0_f32, BLACK))
                            .corner_radius(CornerRadius::same(2)),
                    )
                    .clicked()
                {
                    *value = !*value;
                    changed = true;
                }
            });
        });
    });
    changed
}

fn current_rss_mb() -> f64 {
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

fn parse_start_tab() -> Option<Tab> {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if args[i] == "--start-tab" {
            if let Some(val) = args.get(i + 1) {
                return match val.to_ascii_lowercase().as_str() {
                    "overview" => Some(Tab::Overview),
                    "scanner" => Some(Tab::Scanner),
                    "ports" => Some(Tab::PortGuard),
                    "cleaner" => Some(Tab::Cleaner),
                    "vault" => Some(Tab::VaultStartup),
                    "assistant" => Some(Tab::Assistant),
                    _ => None,
                };
            }
        }
    }
    None
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AegisRust — Lightweight Security Suite")
            .with_inner_size([1160.0, 720.0])
            .with_min_inner_size([920.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "AegisRust",
        options,
        Box::new(|cc| Ok(Box::new(AegisApp::new(cc)))),
    )
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, ScrollArea, Stroke, Vec2};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

const WINDOW_BG: Color32 = Color32::from_rgb(22, 27, 34);
const SHEET_BG: Color32 = Color32::from_rgb(29, 34, 43);
const CARD_BG: Color32 = Color32::from_rgb(40, 46, 57);
const BORDER: Color32 = Color32::from_rgb(56, 64, 78);
const ACCENT: Color32 = Color32::from_rgb(107, 213, 255);
const GREEN: Color32 = Color32::from_rgb(61, 214, 140);
const AMBER: Color32 = Color32::from_rgb(247, 201, 72);
const RED: Color32 = Color32::from_rgb(255, 90, 95);
const BLACK: Color32 = Color32::from_rgb(12, 17, 23);

const ICON_64_RGBA: &[u8] = include_bytes!("../../../assets/icon_64.rgba");
const ICON_ICO: &[u8] = include_bytes!("../../../assets/icon.ico");

#[cfg(feature = "bundle")]
const BIN_GUI: &[u8] = include_bytes!("../../../target/release/aegisrust.exe");
#[cfg(feature = "bundle")]
const BIN_DAEMON: &[u8] = include_bytes!("../../../target/release/aegis-daemon.exe");
#[cfg(feature = "bundle")]
const BIN_CLI: &[u8] = include_bytes!("../../../target/release/aegis-cli.exe");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Install,
    Uninstall,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Configure,
    Running,
    Done,
    Failed,
}

enum ProgressMsg {
    Step(f32, String),
    Done(String),
    Error(String),
}

struct InstallerApp {
    mode: Mode,
    stage: Stage,
    is_admin: bool,
    install_dir: String,
    register_system_app: bool,
    desktop_shortcut: bool,
    start_menu_shortcut: bool,
    autostart: bool,
    launch_after: bool,
    progress: f32,
    logs: Vec<String>,
    result_msg: String,
    rx: Receiver<ProgressMsg>,
    tx: Sender<ProgressMsg>,
    icon_tex: Option<egui::TextureHandle>,
}

impl InstallerApp {
    fn new(cc: &eframe::CreationContext<'_>, uninstall: bool) -> Self {
        apply_theme(&cc.egui_ctx);
        let is_admin = check_is_admin();
        let default_dir = if uninstall {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.display().to_string()))
                .unwrap_or_else(default_install_dir)
        } else {
            default_install_dir()
        };
        let (tx, rx) = channel();
        let img = egui::ColorImage::from_rgba_unmultiplied([64, 64], ICON_64_RGBA);
        let icon_tex = Some(cc.egui_ctx.load_texture("setup_icon", img, Default::default()));

        Self {
            mode: if uninstall {
                Mode::Uninstall
            } else {
                Mode::Install
            },
            stage: Stage::Configure,
            is_admin,
            install_dir: default_dir,
            register_system_app: true,
            desktop_shortcut: true,
            start_menu_shortcut: true,
            autostart: true,
            launch_after: true,
            progress: 0.0,
            logs: Vec::new(),
            result_msg: String::new(),
            rx,
            tx,
            icon_tex,
        }
    }

    fn start_install(&mut self) {
        let dir = PathBuf::from(self.install_dir.trim());
        let opts = InstallOpts {
            dir,
            register_system_app: self.register_system_app,
            desktop_shortcut: self.desktop_shortcut,
            start_menu_shortcut: self.start_menu_shortcut,
            autostart: self.autostart,
            is_admin: self.is_admin,
        };
        self.stage = Stage::Running;
        self.logs.clear();
        self.progress = 0.05;
        let tx = self.tx.clone();
        thread::spawn(move || match run_install(&opts, &tx) {
            Ok(msg) => {
                let _ = tx.send(ProgressMsg::Done(msg));
            }
            Err(err) => {
                let _ = tx.send(ProgressMsg::Error(err));
            }
        });
    }

    fn start_uninstall(&mut self) {
        let dir = PathBuf::from(self.install_dir.trim());
        self.stage = Stage::Running;
        self.logs.clear();
        self.progress = 0.1;
        let tx = self.tx.clone();
        thread::spawn(move || match run_uninstall(&dir, &tx) {
            Ok(msg) => {
                let _ = tx.send(ProgressMsg::Done(msg));
            }
            Err(err) => {
                let _ = tx.send(ProgressMsg::Error(err));
            }
        });
    }
}

impl eframe::App for InstallerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                ProgressMsg::Step(p, line) => {
                    self.progress = p;
                    self.logs.push(line);
                }
                ProgressMsg::Done(msg) => {
                    self.progress = 1.0;
                    self.result_msg = msg.clone();
                    self.logs.push(msg);
                    self.stage = Stage::Done;
                }
                ProgressMsg::Error(err) => {
                    self.result_msg = err.clone();
                    self.logs.push(format!("ERROR: {err}"));
                    self.stage = Stage::Failed;
                }
            }
        }

        egui::TopBottomPanel::top("setup_header")
            .exact_height(68.0)
            .frame(egui::Frame::new().fill(WINDOW_BG).inner_margin(Margin::symmetric(20, 12)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(tex) = &self.icon_tex {
                        ui.image((tex.id(), Vec2::splat(42.0)));
                    }
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        let title = if self.mode == Mode::Uninstall {
                            "Uninstall AegisRust PC Manager"
                        } else {
                            "AegisRust PC Manager Setup"
                        };
                        ui.label(RichText::new(title).size(18.0).strong().color(Color32::WHITE));
                        ui.label(
                            RichText::new(format!(
                                "v{} • Real-Time Antivirus, PC Boost & Active Blocker",
                                env!("CARGO_PKG_VERSION")
                            ))
                            .size(11.5)
                            .color(ACCENT),
                        );
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(SHEET_BG).inner_margin(Margin::symmetric(22, 18)))
            .show(ctx, |ui| match self.stage {
                Stage::Configure => {
                    if self.mode == Mode::Install {
                        self.render_configure_install(ui);
                    } else {
                        self.render_configure_uninstall(ui);
                    }
                }
                Stage::Running => self.render_progress(ui),
                Stage::Done => self.render_done(ui, ctx),
                Stage::Failed => self.render_failed(ui),
            });

        if self.stage == Stage::Running {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }
}

impl InstallerApp {
    fn render_configure_install(&mut self, ui: &mut egui::Ui) {
        #[cfg(not(feature = "bundle"))]
        {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Note: Built without `--features bundle` (dev check mode). Release installer embeds all 3 binaries.")
                        .size(11.5)
                        .color(AMBER),
                );
            });
            ui.add_space(8.0);
        }

        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Choose Install Location").strong().color(Color32::WHITE));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.install_dir)
                        .desired_width((ui.available_width() - 96.0).max(180.0))
                        .font(egui::FontId::monospace(11.5)),
                );
                if ui.button("Browse...").clicked() {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        let chosen = if dir.ends_with("AegisRust") {
                            dir
                        } else {
                            dir.join("AegisRust")
                        };
                        self.install_dir = chosen.display().to_string();
                    }
                }
            });
            if self.install_dir.to_ascii_lowercase().contains("program files") && !self.is_admin {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Program Files requires Administrator rights.")
                            .size(11.5)
                            .color(AMBER),
                    );
                    if ui.button("Restart as Admin").clicked() {
                        relaunch_as_admin();
                    }
                });
            }
        });

        ui.add_space(10.0);
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Installation Options").strong().color(Color32::WHITE));
            ui.add_space(4.0);
            ui.checkbox(
                &mut self.register_system_app,
                "Install as System Application (Add to Windows Installed Apps)",
            );
            ui.checkbox(&mut self.desktop_shortcut, "Create Desktop shortcut");
            ui.checkbox(&mut self.start_menu_shortcut, "Create Start Menu shortcut");
            ui.checkbox(
                &mut self.autostart,
                "Start automatically at boot/login (minimized to tray with active protection)",
            );
            ui.checkbox(
                &mut self.launch_after,
                "Launch AegisRust PC Manager after installation",
            );
        });

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !self.install_dir.trim().is_empty(),
                    primary_btn("Install Now").min_size(Vec2::new(150.0, 38.0)),
                )
                .clicked()
            {
                self.start_install();
            }
            ui.label(
                RichText::new(if self.is_admin {
                    "Mode: System-wide (Admin)"
                } else {
                    "Mode: Current User"
                })
                .size(11.5)
                .color(Color32::from_rgb(160, 170, 186)),
            );
        });
    }

    fn render_configure_uninstall(&mut self, ui: &mut egui::Ui) {
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Remove AegisRust PC Manager from this computer?")
                    .size(15.0)
                    .strong()
                    .color(Color32::WHITE),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("Install directory: {}", self.install_dir))
                    .monospace()
                    .size(11.5)
                    .color(Color32::from_rgb(160, 170, 186)),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("Stops background daemon, removes shortcuts, autostart entry, Installed Apps registration, and application binaries.")
                    .size(12.0)
                    .color(Color32::from_rgb(160, 170, 186)),
            );
        });
        ui.add_space(14.0);
        if ui
            .add(
                egui::Button::new(RichText::new("Uninstall").strong().color(Color32::WHITE))
                    .fill(RED)
                    .corner_radius(CornerRadius::same(6))
                    .min_size(Vec2::new(140.0, 38.0)),
            )
            .clicked()
        {
            self.start_uninstall();
        }
    }

    fn render_progress(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(if self.mode == Mode::Install {
                "Installing AegisRust PC Manager..."
            } else {
                "Uninstalling AegisRust PC Manager..."
            })
            .size(15.5)
            .strong()
            .color(Color32::WHITE),
        );
        ui.add_space(8.0);
        progress_bar(ui, self.progress);
        ui.add_space(10.0);
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().max_height(210.0).stick_to_bottom(true).show(ui, |ui| {
                for line in &self.logs {
                    ui.label(RichText::new(line).monospace().size(11.0).color(Color32::from_rgb(205, 214, 226)));
                }
            });
        });
    }

    fn render_done(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(if self.mode == Mode::Install {
                    "Installation Complete!"
                } else {
                    "Uninstallation Complete"
                })
                .size(17.0)
                .strong()
                .color(GREEN),
            );
            ui.add_space(6.0);
            ui.label(RichText::new(&self.result_msg).size(12.5).color(Color32::WHITE));
        });
        ui.add_space(14.0);
        if ui
            .add(primary_btn("Finish").min_size(Vec2::new(140.0, 38.0)))
            .clicked()
        {
            if self.mode == Mode::Install && self.launch_after {
                let exe = PathBuf::from(self.install_dir.trim()).join("aegisrust.exe");
                if exe.exists() {
                    let _ = std::process::Command::new(exe).spawn();
                }
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn render_failed(&mut self, ui: &mut egui::Ui) {
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Action Failed").size(16.0).strong().color(RED));
            ui.add_space(6.0);
            ui.label(RichText::new(&self.result_msg).size(12.0).color(Color32::WHITE));
        });
        ui.add_space(12.0);
        if ui.button("Back").clicked() {
            self.stage = Stage::Configure;
        }
    }
}

struct InstallOpts {
    dir: PathBuf,
    register_system_app: bool,
    desktop_shortcut: bool,
    start_menu_shortcut: bool,
    autostart: bool,
    is_admin: bool,
}

fn run_install(opts: &InstallOpts, tx: &Sender<ProgressMsg>) -> Result<String, String> {
    let step = |p: f32, msg: &str| {
        let _ = tx.send(ProgressMsg::Step(p, msg.to_string()));
    };

    step(0.10, "Stopping any running AegisRust processes...");
    stop_running_processes();

    step(0.22, &format!("Creating directory {}...", opts.dir.display()));
    fs::create_dir_all(&opts.dir)
        .map_err(|e| format!("Could not create {}: {e} (Try Administrator or choose a user folder.)", opts.dir.display()))?;

    let gui_path = opts.dir.join("aegisrust.exe");
    let daemon_path = opts.dir.join("aegis-daemon.exe");
    let cli_path = opts.dir.join("aegis-cli.exe");
    let ico_path = opts.dir.join("icon.ico");
    let uninst_path = opts.dir.join("Uninstall-AegisRust.exe");

    step(0.40, "Writing application icon...");
    fs::write(&ico_path, ICON_ICO).map_err(|e| format!("Write icon.ico failed: {e}"))?;

    #[cfg(feature = "bundle")]
    {
        step(0.55, "Installing aegisrust.exe (Desktop PC Manager & Active Blocker)...");
        fs::write(&gui_path, BIN_GUI).map_err(|e| format!("Write aegisrust.exe failed: {e}"))?;
        step(0.68, "Installing aegis-daemon.exe (Background Protection Engine)...");
        fs::write(&daemon_path, BIN_DAEMON)
            .map_err(|e| format!("Write aegis-daemon.exe failed: {e}"))?;
        step(0.75, "Installing aegis-cli.exe...");
        fs::write(&cli_path, BIN_CLI).map_err(|e| format!("Write aegis-cli.exe failed: {e}"))?;
    }
    #[cfg(not(feature = "bundle"))]
    {
        let _ = (&gui_path, &daemon_path, &cli_path);
        step(0.65, "Dev build: skipped embedded binary extraction.");
    }

    if let Ok(self_exe) = std::env::current_exe() {
        let _ = fs::copy(self_exe, &uninst_path);
    }

    #[cfg(target_os = "windows")]
    {
        if opts.register_system_app {
            step(0.82, "Registering in Windows Installed Apps...");
            register_uninstall_key(&opts.dir, &gui_path, &ico_path, &uninst_path, opts.is_admin)?;
        }
        if opts.desktop_shortcut {
            step(0.88, "Creating Desktop shortcut...");
            if let Some(desk) = dirs::desktop_dir() {
                create_shortcut(
                    &desk.join("AegisRust PC Manager.lnk"),
                    &gui_path,
                    &ico_path,
                    &opts.dir,
                );
            }
        }
        if opts.start_menu_shortcut {
            step(0.92, "Creating Start Menu shortcut...");
            let sm = if opts.is_admin {
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs")
            } else {
                dirs::data_dir()
                    .unwrap_or_default()
                    .join(r"Microsoft\Windows\Start Menu\Programs")
            };
            create_shortcut(
                &sm.join("AegisRust PC Manager.lnk"),
                &gui_path,
                &ico_path,
                &opts.dir,
            );
        }
        if opts.autostart {
            step(0.96, "Enabling auto-start on boot/login...");
            let val = format!("\"{}\" --minimized", gui_path.display());
            let _ = hidden_cmd("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "AegisRust",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &val,
                    "/f",
                ])
                .status();
        }
    }

    Ok(format!(
        "AegisRust PC Manager v{} is now installed at:\n{}",
        env!("CARGO_PKG_VERSION"),
        opts.dir.display()
    ))
}

fn run_uninstall(dir: &Path, tx: &Sender<ProgressMsg>) -> Result<String, String> {
    let step = |p: f32, msg: &str| {
        let _ = tx.send(ProgressMsg::Step(p, msg.to_string()));
    };
    step(0.15, "Stopping AegisRust processes...");
    stop_running_processes();

    #[cfg(target_os = "windows")]
    {
        step(0.35, "Removing autostart and Installed Apps registration...");
        let _ = hidden_cmd("reg")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "AegisRust",
                "/f",
            ])
            .status();
        for key in [
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\AegisRust",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\AegisRust",
        ] {
            let _ = hidden_cmd("reg").args(["delete", key, "/f"]).status();
        }
        step(0.60, "Removing shortcuts...");
        if let Some(desk) = dirs::desktop_dir() {
            let _ = fs::remove_file(desk.join("AegisRust PC Manager.lnk"));
        }
        if let Some(appdata) = dirs::data_dir() {
            let _ = fs::remove_file(
                appdata.join(r"Microsoft\Windows\Start Menu\Programs\AegisRust PC Manager.lnk"),
            );
        }
        let _ = fs::remove_file(
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\AegisRust PC Manager.lnk",
        );
    }

    step(0.80, "Deleting installed files...");
    for f in ["aegisrust.exe", "aegis-daemon.exe", "aegis-cli.exe", "icon.ico"] {
        let _ = fs::remove_file(dir.join(f));
    }

    Ok("AegisRust PC Manager has been uninstalled. You can delete any remaining folder manually if desired.".to_string())
}

#[cfg(target_os = "windows")]
fn register_uninstall_key(
    dir: &Path,
    _gui: &Path,
    ico: &Path,
    uninst: &Path,
    is_admin: bool,
) -> Result<(), String> {
    let root = if is_admin {
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\AegisRust"
    } else {
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\AegisRust"
    };
    let uninst_cmd = format!("\"{}\" --uninstall", uninst.display());
    let entries = [
        ("DisplayName", "REG_SZ", "AegisRust PC Manager"),
        ("DisplayVersion", "REG_SZ", env!("CARGO_PKG_VERSION")),
        ("Publisher", "REG_SZ", "AegisRust Security"),
        ("InstallLocation", "REG_SZ", &dir.display().to_string()),
        ("DisplayIcon", "REG_SZ", &ico.display().to_string()),
        ("UninstallString", "REG_SZ", &uninst_cmd),
        ("NoModify", "REG_DWORD", "1"),
        ("NoRepair", "REG_DWORD", "1"),
    ];
    for (name, ty, val) in entries {
        let status = hidden_cmd("reg")
            .args(["add", root, "/v", name, "/t", ty, "/d", val, "/f"])
            .status()
            .map_err(|e| format!("reg add failed: {e}"))?;
        if !status.success() {
            return Err(format!("Failed writing registry value {name}"));
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn create_shortcut(lnk: &Path, target: &Path, icon: &Path, workdir: &Path) {
    let ps = format!(
        "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{}'); $s.TargetPath = '{}'; $s.IconLocation = '{}'; $s.WorkingDirectory = '{}'; $s.Save()",
        lnk.display().to_string().replace('\'', "''"),
        target.display().to_string().replace('\'', "''"),
        icon.display().to_string().replace('\'', "''"),
        workdir.display().to_string().replace('\'', "''"),
    );
    let _ = hidden_cmd("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
        .status();
}

fn stop_running_processes() {
    #[cfg(target_os = "windows")]
    for proc_name in ["aegisrust.exe", "aegis-daemon.exe"] {
        let _ = hidden_cmd("taskkill").args(["/IM", proc_name, "/F"]).status();
    }
}

#[cfg(target_os = "windows")]
fn hidden_cmd(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(program);
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

fn check_is_admin() -> bool {
    #[cfg(target_os = "windows")]
    {
        hidden_cmd("net")
            .arg("session")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn relaunch_as_admin() {
    #[cfg(target_os = "windows")]
    if let Ok(exe) = std::env::current_exe() {
        let ps = format!(
            "Start-Process -FilePath '{}' -Verb RunAs",
            exe.display().to_string().replace('\'', "''")
        );
        let _ = hidden_cmd("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .spawn();
        std::process::exit(0);
    }
}

fn default_install_dir() -> String {
    #[cfg(target_os = "windows")]
    {
        if check_is_admin() {
            return r"C:\Program Files\AegisRust".to_string();
        }
        if let Some(local) = dirs::data_local_dir() {
            return local.join("Programs").join("AegisRust").display().to_string();
        }
    }
    dirs::home_dir()
        .map(|h| h.join("AegisRust").display().to_string())
        .unwrap_or_else(|| "AegisRust".to_string())
}

fn apply_theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.window_fill = SHEET_BG;
    v.panel_fill = WINDOW_BG;
    v.override_text_color = Some(Color32::WHITE);
    v.widgets.inactive.bg_fill = Color32::from_rgb(48, 55, 68);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.widgets.inactive.corner_radius = CornerRadius::same(6);
    v.widgets.hovered.bg_fill = Color32::from_rgb(56, 65, 82);
    v.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, ACCENT);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    ctx.set_visuals(v);
}

fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12))
}

fn primary_btn(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).color(BLACK).strong().size(13.5))
        .fill(ACCENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(6))
}

fn progress_bar(ui: &mut egui::Ui, frac: f32) {
    let w = ui.available_width();
    let (bar, _) = ui.allocate_exact_size(Vec2::new(w, 8.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(bar, CornerRadius::same(4), Color32::from_rgb(66, 74, 88));
    let fw = (w * frac.clamp(0.02, 1.0)).max(8.0);
    let fill = egui::Rect::from_min_size(bar.min, Vec2::new(fw, 8.0));
    ui.painter().rect_filled(fill, CornerRadius::same(4), ACCENT);
}

fn load_icon() -> egui::IconData {
    egui::IconData {
        rgba: ICON_64_RGBA.to_vec(),
        width: 64,
        height: 64,
    }
}

fn main() -> eframe::Result<()> {
    let uninstall = std::env::args().any(|a| a == "--uninstall");
    let title = if uninstall {
        "Uninstall AegisRust PC Manager"
    } else {
        "AegisRust PC Manager Setup"
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_icon(load_icon())
            .with_inner_size([540.0, 465.0])
            .with_resizable(false),
        ..Default::default()
    };
    eframe::run_native(
        title,
        options,
        Box::new(move |cc| Ok(Box::new(InstallerApp::new(cc, uninstall)))),
    )
}

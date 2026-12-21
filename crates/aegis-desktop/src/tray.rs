#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Protected,
    Scanning,
    Warning,
    Threat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenDashboard,
    ScanDownloads,
    TogglePause15m,
    ToggleSilentMode,
    Quit,
}

#[cfg(any(target_os = "windows", feature = "tray"))]
mod inner {
    use super::{TrayAction, TrayStatus};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    const BASE_ICON_RGBA: &[u8] = include_bytes!("../../../assets/icon_64.rgba");

    fn make_badge_icon(status: TrayStatus) -> Icon {
        let size = 64usize;
        let mut rgba = BASE_ICON_RGBA.to_vec();
        let dot = match status {
            TrayStatus::Protected => None,
            TrayStatus::Scanning => Some((107u8, 213u8, 255u8)),
            TrayStatus::Warning => Some((247u8, 201u8, 72u8)),
            TrayStatus::Threat => Some((255u8, 90u8, 95u8)),
        };
        if let Some((dr, dg, db)) = dot {
            let (cx, cy) = (51i32, 51i32);
            for y in 36..size {
                for x in 36..size {
                    let dx = x as i32 - cx;
                    let dy = y as i32 - cy;
                    let d2 = dx * dx + dy * dy;
                    let idx = (y * size + x) * 4;
                    if d2 <= 10 * 10 {
                        rgba[idx] = dr;
                        rgba[idx + 1] = dg;
                        rgba[idx + 2] = db;
                        rgba[idx + 3] = 255;
                    } else if d2 <= 13 * 13 {
                        rgba[idx] = 15;
                        rgba[idx + 1] = 22;
                        rgba[idx + 2] = 34;
                        rgba[idx + 3] = 255;
                    }
                }
            }
        }
        Icon::from_rgba(rgba, size as u32, size as u32).expect("valid tray RGBA")
    }

    /// Thread-safe global poll for both tray menu items and left-click/double-click on the icon.
    pub fn poll_global_action() -> Option<TrayAction> {
        if let Ok(event) = MenuEvent::receiver().try_recv() {
            return match event.id.0.as_str() {
                "open" => Some(TrayAction::OpenDashboard),
                "scan_dl" => Some(TrayAction::ScanDownloads),
                "pause_15" => Some(TrayAction::TogglePause15m),
                "silent" => Some(TrayAction::ToggleSilentMode),
                "quit" => Some(TrayAction::Quit),
                _ => None,
            };
        }
        if let Ok(event) = TrayIconEvent::receiver().try_recv() {
            match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => return Some(TrayAction::OpenDashboard),
                _ => {}
            }
        }
        None
    }

    pub struct SystemTray {
        tray: TrayIcon,
        last_status: TrayStatus,
    }

    impl SystemTray {
        pub fn new() -> Option<Self> {
            let menu = Menu::new();
            let open = MenuItem::with_id("open", "Open AegisRust PC Manager", true, None);
            let scan = MenuItem::with_id("scan_dl", "Quick Health Scan", true, None);
            let pause = MenuItem::with_id("pause_15", "Pause Real-Time Shield (15m)", true, None);
            let silent = MenuItem::with_id("silent", "Toggle Gaming / Silent Mode", true, None);
            let sep = PredefinedMenuItem::separator();
            let quit = MenuItem::with_id("quit", "Quit AegisRust", true, None);
            let _ = menu.append_items(&[&open, &scan, &pause, &silent, &sep, &quit]);

            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip("AegisRust PC Manager — Protected")
                .with_icon(make_badge_icon(TrayStatus::Protected))
                .build()
                .ok()?;

            Some(Self {
                tray,
                last_status: TrayStatus::Protected,
            })
        }

        pub fn set_status(&mut self, status: TrayStatus) {
            if self.last_status == status {
                return;
            }
            self.last_status = status;
            let _ = self.tray.set_icon(Some(make_badge_icon(status)));
            let tip = match status {
                TrayStatus::Protected => "AegisRust PC Manager — Protected",
                TrayStatus::Scanning => "AegisRust PC Manager — Scanning...",
                TrayStatus::Warning => "AegisRust PC Manager — Attention Required",
                TrayStatus::Threat => "AegisRust PC Manager — Threat Blocked!",
            };
            let _ = self.tray.set_tooltip(Some(tip));
        }
    }
}

#[cfg(not(any(target_os = "windows", feature = "tray")))]
mod inner {
    use super::{TrayAction, TrayStatus};
    pub fn poll_global_action() -> Option<TrayAction> {
        None
    }
    pub struct SystemTray;
    impl SystemTray {
        pub fn new() -> Option<Self> {
            None
        }
        pub fn set_status(&mut self, _status: TrayStatus) {}
    }
}

pub use inner::{poll_global_action, SystemTray};

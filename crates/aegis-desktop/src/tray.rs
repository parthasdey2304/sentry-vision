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
    use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

    fn make_badge_icon(status: TrayStatus) -> Icon {
        let size = 32usize;
        let mut rgba = vec![0u8; size * size * 4];
        let (r, g, b) = match status {
            TrayStatus::Protected => (0u8, 230u8, 118u8), // Emerald green
            TrayStatus::Scanning => (56u8, 189u8, 248u8), // Electric blue
            TrayStatus::Warning => (255u8, 214u8, 10u8),  // Electric yellow/amber
            TrayStatus::Threat => (255u8, 59u8, 48u8),    // Crimson red
        };
        for y in 0..size {
            for x in 0..size {
                let idx = (y * size + x) * 4;
                let border = x < 2 || x >= size - 2 || y < 2 || y >= size - 2;
                let inner_shield = x >= 6 && x < size - 6 && y >= 6 && y < size - 6;
                if border {
                    rgba[idx] = 0;
                    rgba[idx + 1] = 0;
                    rgba[idx + 2] = 0;
                    rgba[idx + 3] = 255;
                } else if inner_shield {
                    rgba[idx] = r;
                    rgba[idx + 1] = g;
                    rgba[idx + 2] = b;
                    rgba[idx + 3] = 255;
                } else {
                    rgba[idx] = 13;
                    rgba[idx + 1] = 15;
                    rgba[idx + 2] = 18;
                    rgba[idx + 3] = 255;
                }
            }
        }
        Icon::from_rgba(rgba, size as u32, size as u32).expect("valid tray RGBA")
    }

    pub struct SystemTray {
        tray: TrayIcon,
        last_status: TrayStatus,
    }

    impl SystemTray {
        pub fn new() -> Option<Self> {
            let menu = Menu::new();
            let open = MenuItem::with_id("open", "Open AegisRust Dashboard", true, None);
            let scan = MenuItem::with_id("scan_dl", "Scan Downloads", true, None);
            let pause = MenuItem::with_id("pause_15", "Pause Real-Time Shield (15m)", true, None);
            let silent = MenuItem::with_id("silent", "Toggle Gaming / Silent Mode", true, None);
            let sep = PredefinedMenuItem::separator();
            let quit = MenuItem::with_id("quit", "Quit AegisRust", true, None);
            let _ = menu.append_items(&[&open, &scan, &pause, &silent, &sep, &quit]);

            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip("AegisRust — Protected")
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
                TrayStatus::Protected => "AegisRust — Protected",
                TrayStatus::Scanning => "AegisRust — Scanning...",
                TrayStatus::Warning => "AegisRust — Attention Required",
                TrayStatus::Threat => "AegisRust — Threat Detected!",
            };
            let _ = self.tray.set_tooltip(Some(tip));
        }

        pub fn poll_action(&self) -> Option<TrayAction> {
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
            None
        }
    }
}

#[cfg(not(any(target_os = "windows", feature = "tray")))]
mod inner {
    use super::{TrayAction, TrayStatus};
    pub struct SystemTray;
    impl SystemTray {
        pub fn new() -> Option<Self> {
            None
        }
        pub fn set_status(&mut self, _status: TrayStatus) {}
        pub fn poll_action(&self) -> Option<TrayAction> {
            None
        }
    }
}

pub use inner::SystemTray;

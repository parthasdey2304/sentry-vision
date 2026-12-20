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
        let (tl, tr, bl, br) = match status {
            TrayStatus::Protected => (
                (56u8, 189u8, 248u8),
                (52u8, 211u8, 153u8),
                (74u8, 222u8, 128u8),
                (96u8, 165u8, 250u8),
            ),
            TrayStatus::Scanning => (
                (107u8, 213u8, 255u8),
                (56u8, 189u8, 248u8),
                (96u8, 165u8, 250u8),
                (34u8, 211u8, 238u8),
            ),
            TrayStatus::Warning => (
                (247u8, 201u8, 72u8),
                (251u8, 191u8, 36u8),
                (245u8, 158u8, 11u8),
                (253u8, 224u8, 71u8),
            ),
            TrayStatus::Threat => (
                (255u8, 90u8, 95u8),
                (239u8, 68u8, 68u8),
                (220u8, 38u8, 38u8),
                (248u8, 113u8, 113u8),
            ),
        };
        let draw_petal = |x: usize, y: usize, cx: f32, cy: f32| -> bool {
            let dx = (x as f32 - cx).abs();
            let dy = (y as f32 - cy).abs();
            dx <= 6.2 && dy <= 6.2 && (dx * dx + dy * dy <= 58.0)
        };
        for y in 0..size {
            for x in 0..size {
                let idx = (y * size + x) * 4;
                let color = if draw_petal(x, y, 8.5, 8.5) {
                    Some(tl)
                } else if draw_petal(x, y, 22.5, 8.5) {
                    Some(tr)
                } else if draw_petal(x, y, 8.5, 22.5) {
                    Some(bl)
                } else if draw_petal(x, y, 22.5, 22.5) {
                    Some(br)
                } else {
                    None
                };
                if let Some((r, g, b)) = color {
                    rgba[idx] = r;
                    rgba[idx + 1] = g;
                    rgba[idx + 2] = b;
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
                TrayStatus::Threat => "AegisRust PC Manager — Threat Detected!",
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
